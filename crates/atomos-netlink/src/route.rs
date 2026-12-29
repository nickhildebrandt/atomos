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

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use atomos_ip_address::{Family, Prefix};
use atomos_network_plan::{BondMode, MacvlanMode};
use netlink_packet_route::address::{
    AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage,
};
use netlink_packet_route::link::{
    AfSpecBridge, AfSpecInet, AfSpecUnspec, BridgeFlag, BridgeVlanInfo, BridgeVlanInfoFlags,
    InetDevConf, InfoBond, InfoBridge, InfoBridgePort, InfoData, InfoKind, InfoMacVlan,
    InfoPortData, InfoPortKind, InfoVlan, InfoVxlan, LinkAttribute, LinkExtentMask, LinkFlags,
    LinkInfo, LinkMessage, MacVlanMode, State,
};
use netlink_packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteMetric, RouteProtocol, RouteScope, RouteType,
    RouteVia,
};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use crate::attributes::Malformed;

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
/// the bridge itself, where `own` -- a member of the VLAN `vid` as
/// `membership` says (`RTM_SETLINK` of the bridge family with
/// `IFLA_BRIDGE_VLAN_INFO`, as `bridge vlan add` asks it); a member already
/// is made one as said.
#[must_use]
pub fn add_vlan(
    index: u32,
    vid: u16,
    membership: VlanMembership,
    own: bool,
) -> RouteNetlinkMessage {
    let mut flags = BridgeVlanInfoFlags::empty();
    flags.set(BridgeVlanInfoFlags::Pvid, membership.pvid);
    flags.set(BridgeVlanInfoFlags::Untagged, membership.untagged);
    RouteNetlinkMessage::SetLink(vlan_message(index, vid, flags, own))
}

/// The request that takes the link of index `index` out of the VLAN `vid`
/// (`RTM_DELLINK` of the bridge family, as `bridge vlan del` asks it).
#[must_use]
pub fn remove_vlan(index: u32, vid: u16, own: bool) -> RouteNetlinkMessage {
    RouteNetlinkMessage::DelLink(vlan_message(index, vid, BridgeVlanInfoFlags::empty(), own))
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

/// A link message of the bridge family about one VLAN of a link: to the
/// bridge's own VLANs where `own` (`BRIDGE_FLAGS_SELF`), else the port's,
/// which its bridge keeps (`BRIDGE_FLAGS_MASTER`, the kernel's default).
fn vlan_message(index: u32, vid: u16, flags: BridgeVlanInfoFlags, own: bool) -> LinkMessage {
    let mut message = LinkMessage::default();
    message.header.interface_family = AddressFamily::Bridge;
    message.header.index = index;
    let mut specs = Vec::new();
    if own {
        specs.push(AfSpecBridge::Flags(BridgeFlag::LowerDev));
    }
    specs.push(AfSpecBridge::VlanInfo(BridgeVlanInfo { flags, vid }));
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

/// A link: every link the kernel has, named.
#[must_use]
pub fn link(message: &LinkMessage) -> Option<KernelLink> {
    let mut name = None;
    let mut master = None;
    let mut parent = None;
    let mut kind = KernelKind::Device;
    let mut inet = None;
    let mut state = State::Unknown;
    let mut port = None;
    for attribute in &message.attributes {
        match attribute {
            LinkAttribute::IfName(found) => name = Some(found.clone()),
            LinkAttribute::OperState(found) => state = *found,
            LinkAttribute::Controller(index) => master = Some(*index),
            LinkAttribute::Link(index) => parent = Some(*index),
            LinkAttribute::LinkInfo(infos) => {
                kind = kind_of(infos);
                port = port_of(infos);
            }
            LinkAttribute::AfSpecUnspec(families) => {
                inet = configuration(families).or(inet);
            }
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
    })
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
        (Some(InfoKind::Bridge), data) => KernelKind::Bridge {
            vlan_filtering: match data {
                Some(InfoData::Bridge(bridge)) => bridge.iter().find_map(|info| match info {
                    InfoBridge::VlanFiltering(filtering) => Some(*filtering),
                    _ => None,
                }),
                _ => None,
            },
        },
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
mod tests {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_ip_address::Family;
    use netlink_packet_core::{DefaultNla, Nla as _};
    use netlink_packet_route::address::{
        AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage,
    };
    use netlink_packet_route::link::{
        AfSpecBridge, AfSpecInet, AfSpecInet6, AfSpecUnspec, BondMode, BridgeFlag, BridgeVlanInfo,
        BridgeVlanInfoFlags, InetDevConf, InfoBond, InfoBridge, InfoBridgePort, InfoData, InfoKind,
        InfoMacVlan, InfoPortData, InfoPortKind, InfoVlan, InfoVxlan, LinkAttribute,
        LinkExtentMask, LinkFlags, LinkInfo, LinkMessage, MacVlanMode, State,
    };
    use netlink_packet_route::neighbour::{
        NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
    };
    use netlink_packet_route::route::{
        RouteAddress, RouteAttribute, RouteMessage, RouteMetric, RoutePreference, RouteProtocol,
        RouteRealm, RouteType, RouteVia,
    };
    use netlink_packet_route::rule::{
        RuleAction, RuleAttribute, RuleFlags, RuleMessage, RulePortRange, RuleUidRange,
    };
    use netlink_packet_route::{AddressFamily, IpProtocol, RouteNetlinkMessage};
    use proptest::prelude::{
        Just, Strategy, TestCaseError, any, prop_assert, prop_assert_eq, prop_oneof, proptest,
    };

    use super::{
        BridgePort, Congestion, InetSetting, KernelKind, KernelLink, KernelNeighbour, KernelRoute,
        KernelRule, LONGEST_CONGESTION_NAME, Medium, ObservedRule, UNICAST, VlanMembership,
        WiderRule, add_vlan, add_vxlan, address, bridge_vlans, link, link_in, neighbour, observed,
        port_vlans, remove_link, remove_vlan, route, route_message, rule, set_bridge_port,
        set_inet,
    };
    use crate::attributes::Malformed;
    use crate::{Heard, Requests};

    fn named(name: &str, attributes: Vec<LinkAttribute>) -> LinkMessage {
        let mut message = LinkMessage::default();
        message.header.index = 2;
        message
            .attributes
            .push(LinkAttribute::IfName(name.to_owned()));
        message.attributes.extend(attributes);
        message
    }

    fn kind(infos: Vec<LinkInfo>) -> KernelKind {
        link(&named("x", vec![LinkAttribute::LinkInfo(infos)]))
            .expect("a link")
            .kind
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_link_without_a_name_is_passed_over() {
        assert_eq!(link(&LinkMessage::default()), None);
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_card_reads_with_its_flags_and_master() {
        let mut message = named(
            "eth0",
            vec![
                LinkAttribute::Controller(7),
                LinkAttribute::Link(2),
                LinkAttribute::Mtu(1500),
            ],
        );
        message.header.flags = LinkFlags::Up | LinkFlags::LowerUp;
        let card = link(&message).expect("a link");
        assert_eq!(card.kind, KernelKind::Device);
        assert_eq!(card.master, Some(7));
        assert_eq!(card.parent, None, "a link that names itself is on none");
        assert!(card.up);
        assert_eq!(card.inet, None, "no IPv4 configuration said");
        let released = link(&named("eth0", vec![LinkAttribute::Controller(0)])).expect("a link");
        assert_eq!(released.master, None, "master 0 is none");
    }

    /// Verifies: REQ-NETLINK-6, REQ-NETLINK-9. Technique: partition. Oracle: specification.
    /// A link's carrier, operational state and multicast are read as its
    /// flags and `IFLA_OPERSTATE` say; a link that says no state is in the
    /// state the kernel's documentation gives one nobody set, unknown.
    #[test]
    fn a_link_reads_with_its_carrier_operational_state_and_kind_of_traffic() {
        let mut message = named(
            "eth0",
            vec![
                LinkAttribute::Carrier(1),
                LinkAttribute::OperState(State::Dormant),
            ],
        );
        message.header.flags = LinkFlags::Up | LinkFlags::LowerUp | LinkFlags::Multicast;
        let card = link(&message).expect("a link");
        assert!(card.carrier && card.multicast);
        assert_eq!(card.state, State::Dormant);
        let mut message = named("lo", Vec::new());
        message.header.flags = LinkFlags::Up | LinkFlags::Loopback | LinkFlags::Multicast;
        let loopback = link(&message).expect("a link");
        assert!(
            !loopback.carrier && !loopback.multicast,
            "a loopback carries no multicast to a network, whatever its flags"
        );
        assert_eq!(loopback.state, State::Unknown, "no state said");
        // A message of the route family says a link where it is a link's.
        let said = link_in(&RouteNetlinkMessage::NewLink(message.clone())).expect("a link");
        assert_eq!(said, loopback);
        assert_eq!(link_in(&RouteNetlinkMessage::DelLink(message)), None);
        assert_eq!(
            link_in(&RouteNetlinkMessage::NewAddress(AddressMessage::default())),
            None
        );
    }

    /// A link of `kind`, up where `up` says, its carrier on where `carrier`
    /// says, in `state`.
    fn of(kind: KernelKind, up: bool, carrier: bool, state: State) -> KernelLink {
        KernelLink {
            index: 2,
            name: "x".to_owned(),
            kind,
            master: None,
            parent: None,
            up,
            carrier,
            state,
            multicast: true,
            medium: Medium::Shared,
            inet: None,
            port: None,
        }
    }

    /// Verifies: REQ-NETLINK-9. Technique: decision-table. Oracle: specification.
    /// The rule's table, one row for each way a link can be found: a wire's
    /// end just up, before the kernel's link watch wrote its state, neither
    /// transmits nor stays so -- it is coming up --; once written up it
    /// transmits; a dummy link and a `WireGuard` link transmit in the
    /// unknown state they keep; a card the kernel says is dormant waits for
    /// its supplicant and is not coming up; one down or without its carrier
    /// is neither.
    #[test]
    fn whether_a_link_transmits_is_decided_by_its_state_carrier_and_kind() {
        let rows = [
            (
                of(KernelKind::Veth, true, true, State::Unknown),
                false,
                true,
            ),
            (of(KernelKind::Veth, true, true, State::Down), false, true),
            (of(KernelKind::Veth, true, true, State::Up), true, false),
            (
                of(KernelKind::Veth, true, false, State::Unknown),
                false,
                false,
            ),
            (of(KernelKind::Veth, false, true, State::Up), false, false),
            (
                of(KernelKind::Dummy, true, true, State::Unknown),
                true,
                false,
            ),
            (
                of(KernelKind::Wireguard, true, true, State::Unknown),
                true,
                false,
            ),
            (
                of(KernelKind::Device, true, true, State::Unknown),
                true,
                false,
            ),
            (
                of(KernelKind::Device, true, true, State::Dormant),
                false,
                false,
            ),
            (
                of(KernelKind::Device, true, true, State::Testing),
                false,
                false,
            ),
            (of(KernelKind::Device, true, false, State::Up), false, false),
            (
                of(
                    KernelKind::Vlan { id: 7 },
                    true,
                    true,
                    State::LowerLayerDown,
                ),
                false,
                true,
            ),
            (
                of(
                    KernelKind::Other("ipvlan".to_owned()),
                    true,
                    true,
                    State::Unknown,
                ),
                true,
                false,
            ),
        ];
        for (found, transmits, coming_up) in rows {
            assert_eq!(found.transmits(), transmits, "{found:?}");
            assert_eq!(found.coming_up(), coming_up, "{found:?}");
        }
    }

    /// Every kind of link atomos names, and one it does not.
    fn any_kind() -> impl Strategy<Value = KernelKind> {
        prop_oneof![
            Just(KernelKind::Device),
            Just(KernelKind::Veth),
            Just(KernelKind::Bond { mode: None }),
            any::<u16>().prop_map(|id| KernelKind::Vlan { id }),
            Just(KernelKind::Bridge {
                vlan_filtering: None
            }),
            Just(KernelKind::Dummy),
            Just(KernelKind::Macvlan { mode: None }),
            Just(KernelKind::Wireguard),
            "[a-z]{1,8}".prop_map(KernelKind::Other),
        ]
    }

    /// Every operational state the kernel says (`IF_OPER_*`, `if.h`), and
    /// one it may add.
    fn any_state() -> impl Strategy<Value = State> {
        prop_oneof![
            Just(State::Unknown),
            Just(State::NotPresent),
            Just(State::Down),
            Just(State::LowerLayerDown),
            Just(State::Testing),
            Just(State::Dormant),
            Just(State::Up),
            (7_u8..=u8::MAX).prop_map(State::Other),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-NETLINK-9. Technique: property. Oracle: the rule
        /// as REQ-NETLINK-9 states it, restated here: whether a kind keeps
        /// the unknown state is the kind table's, held to real links by
        /// atomos-testkit's `tests/card.rs`, not this property's.
        /// Property: over every kind, state, carrier and flag, a link
        /// transmits exactly where the rule says -- up, its carrier on, its
        /// state `IF_OPER_UP`, or `IF_OPER_UNKNOWN` on a kind that keeps it
        /// (`operstates.rst`: a state no driver set is to be used) -- a link
        /// is never both transmitting and coming up, and a link coming up
        /// is one whose carrier the link watch has yet to turn into a
        /// state: up, its carrier on, not dormant, under test or absent.
        #[test]
        fn a_link_transmits_exactly_where_the_rule_says(
            kind in any_kind(),
            state in any_state(),
            up in any::<bool>(),
            carrier in any::<bool>(),
        ) {
            let found = of(kind.clone(), up, carrier, state);
            let documented = match state {
                State::Up => true,
                State::Unknown => !kind.states_its_operation(),
                _ => false,
            };
            prop_assert_eq!(found.transmits(), up && carrier && documented);
            prop_assert!(!(found.transmits() && found.coming_up()));
            let settled = matches!(
                state,
                State::Up | State::Dormant | State::Testing | State::NotPresent | State::Other(_)
            );
            prop_assert_eq!(
                found.coming_up(),
                up && carrier && !documented && !settled
            );
        }
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_link_that_is_down_has_no_carrier_whatever_the_attribute_says() {
        // Partition: up with its lower layer, up without, and down with
        // the attribute on -- the case `IFLA_CARRIER` alone would call a
        // carrier (rtnetlink(7)); the flag `IFF_LOWER_UP` is the one word.
        let carrier = |flags: LinkFlags, attribute: u8| {
            let mut message = named("eth0", vec![LinkAttribute::Carrier(attribute)]);
            message.header.flags = flags;
            link(&message).expect("a link").carrier
        };
        assert!(carrier(LinkFlags::Up | LinkFlags::LowerUp, 1));
        assert!(!carrier(LinkFlags::Up, 0));
        assert!(!carrier(LinkFlags::empty(), 1), "down, the attribute on");
    }

    /// Verifies: REQ-NETLINK-6. Technique: boundary. Oracle: specification
    /// (`inet_set_link_af`, which sets each attribute of `IFLA_INET_CONF`
    /// it is given by its number, nought as any other).
    /// A request that sets a link's IPv4 settings says each, its value of
    /// nought included, by its number in a nested `IFLA_INET_CONF`, in a
    /// `RTM_SETLINK` of the link's index, and nothing else.
    #[test]
    fn the_request_for_a_link_s_ipv4_settings_says_each_by_its_number() {
        let request = set_inet(
            7,
            &[
                (InetSetting::SendRedirects, 0),
                (InetSetting::PromoteSecondaries, 1),
            ],
        )
        .expect("written");
        let RouteNetlinkMessage::SetLink(message) = request else {
            panic!("a link set: {request:?}");
        };
        assert_eq!(message.header.index, 7);
        let [LinkAttribute::AfSpecUnspec(families)] = message.attributes.as_slice() else {
            panic!("one attribute: {:?}", message.attributes);
        };
        let [AfSpecUnspec::Inet(inet)] = families.as_slice() else {
            panic!("the IPv4 family alone: {families:?}");
        };
        let [AfSpecInet::Other(nested)] = inet.as_slice() else {
            panic!("one attribute: {inet:?}");
        };
        assert_eq!(nested.kind(), 1 | 0x8000, "IFLA_INET_CONF, nested");
        let mut value = vec![0; nested.value_len()];
        nested.emit_value(&mut value);
        let said: Vec<(u16, u32)> = crate::attributes::read(&value)
            .expect("attributes")
            .iter()
            .map(|attribute| (attribute.kind, attribute.u32().expect("a word")))
            .collect();
        assert_eq!(said, [(6, 0), (20, 1)]);
    }

    #[test]
    fn the_loopback_is_its_own_kind_whatever_else_it_says() {
        // The kernel's flag decides (`IFF_LOOPBACK`), not a name or a kind.
        let mut message = named("lo", vec![LinkAttribute::Carrier(1)]);
        message.header.flags = LinkFlags::Up | LinkFlags::Loopback;
        assert_eq!(link(&message).expect("a link").kind, KernelKind::Loopback);
        let mut renamed = named("eth0", Vec::new());
        renamed.header.flags = LinkFlags::Loopback;
        assert_eq!(link(&renamed).expect("a link").kind, KernelKind::Loopback);
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification
    /// (`linux/ip.h`'s `IPV4_DEVCONF_*`, and the sysctl's names).
    /// A link's IPv4 configuration is read as each setting atomos writes
    /// per link, each by its own field of `IFLA_INET_CONF` -- the field the
    /// kernel numbers it by, as the request that writes it numbers it --;
    /// a link whose IPv4 family says no configuration has none.
    #[test]
    fn a_link_s_ipv4_configuration_says_each_setting_written_per_link() {
        let mut conf = InetDevConf::default();
        conf.proxy_arp = 1;
        conf.proxy_arp_pvlan = 2;
        conf.accept_redirects = 3;
        conf.secure_redirects = 4;
        conf.send_redirects = 5;
        conf.rp_filter = 6;
        conf.promote_secondaries = 7;
        conf.ignore_routes_with_linkdown = 8;
        conf.forwarding = 99;
        let families = vec![
            AfSpecUnspec::Inet6(vec![AfSpecInet6::Other(DefaultNla::new(99, Vec::new()))]),
            AfSpecUnspec::Inet(vec![
                AfSpecInet::Other(DefaultNla::new(99, Vec::new())),
                AfSpecInet::DevConf(conf),
            ]),
        ];
        let inet = link(&named("eth0", vec![LinkAttribute::AfSpecUnspec(families)]))
            .expect("a link")
            .inet
            .expect("an IPv4 configuration");
        let read: Vec<(u16, &str, u32)> = inet
            .iter()
            .map(|(setting, value)| (setting.number(), setting.word(), *value))
            .collect();
        assert_eq!(
            read,
            [
                (3, "proxy_arp", 1),
                (4, "accept_redirects", 3),
                (5, "secure_redirects", 4),
                (6, "send_redirects", 5),
                (8, "rp_filter", 6),
                (20, "promote_secondaries", 7),
                (25, "proxy_arp_pvlan", 2),
                (29, "ignore_routes_with_linkdown", 8),
            ]
        );
        assert_eq!(InetSetting::ALL.len(), inet.len(), "every setting, once");
        assert_eq!(InetSetting::RpFilter.to_string(), "rp_filter");
        let silent = vec![AfSpecUnspec::Inet(vec![AfSpecInet::Other(
            DefaultNla::new(99, Vec::new()),
        )])];
        assert_eq!(
            link(&named("eth0", vec![LinkAttribute::AfSpecUnspec(silent)]))
                .expect("a link")
                .inet,
            None
        );
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
    #[test]
    fn kinds_without_their_data_read_as_unsaid() {
        assert_eq!(
            kind(vec![LinkInfo::Kind(InfoKind::Bond)]),
            KernelKind::Bond { mode: None }
        );
        assert_eq!(
            kind(vec![LinkInfo::Kind(InfoKind::Vlan)]),
            KernelKind::Vlan { id: 0 }
        );
        assert_eq!(
            kind(vec![LinkInfo::Kind(InfoKind::Bridge)]),
            KernelKind::Bridge {
                vlan_filtering: None
            }
        );
        assert_eq!(
            kind(vec![LinkInfo::Kind(InfoKind::MacVlan)]),
            KernelKind::Macvlan { mode: None }
        );
        assert_eq!(
            kind(vec![LinkInfo::Data(InfoData::Bond(Vec::new()))]),
            KernelKind::Device
        );
        assert_eq!(kind(vec![LinkInfo::Kind(InfoKind::Veth)]), KernelKind::Veth);
        assert_eq!(
            kind(vec![LinkInfo::Kind(InfoKind::Vxlan)]),
            KernelKind::Other("vxlan".to_owned())
        );
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
    #[test]
    fn data_the_plan_has_no_word_for_reads_as_unsaid() {
        let bond = |info: Vec<InfoBond>| {
            kind(vec![
                LinkInfo::Kind(InfoKind::Bond),
                LinkInfo::Data(InfoData::Bond(info)),
            ])
        };
        assert_eq!(
            bond(vec![
                InfoBond::MiiMon(100),
                InfoBond::Mode(BondMode::Broadcast)
            ]),
            KernelKind::Bond { mode: None }
        );
        assert_eq!(
            kind(vec![
                LinkInfo::Kind(InfoKind::Vlan),
                LinkInfo::Data(InfoData::Vlan(vec![InfoVlan::Protocol(
                    netlink_packet_route::link::VlanProtocol::Ieee8021Q
                )])),
            ]),
            KernelKind::Vlan { id: 0 }
        );
        assert_eq!(
            kind(vec![
                LinkInfo::Kind(InfoKind::Bridge),
                LinkInfo::Data(InfoData::Bridge(vec![InfoBridge::Priority(1)])),
            ]),
            KernelKind::Bridge {
                vlan_filtering: None
            }
        );
        for mode in [MacVlanMode::Passthrough, MacVlanMode::Source] {
            assert_eq!(
                kind(vec![
                    LinkInfo::Kind(InfoKind::MacVlan),
                    LinkInfo::Data(InfoData::MacVlan(vec![
                        InfoMacVlan::MacAddrCount(0),
                        InfoMacVlan::Mode(mode),
                    ])),
                ]),
                KernelKind::Macvlan { mode: None }
            );
        }
        // Data of another kind than the link's says nothing of it.
        assert_eq!(
            kind(vec![
                LinkInfo::Kind(InfoKind::Bond),
                LinkInfo::Data(InfoData::Bridge(Vec::new())),
            ]),
            KernelKind::Bond { mode: None }
        );
        assert_eq!(
            kind(vec![
                LinkInfo::Kind(InfoKind::Vlan),
                LinkInfo::Data(InfoData::Bridge(Vec::new())),
            ]),
            KernelKind::Vlan { id: 0 }
        );
        assert_eq!(
            kind(vec![
                LinkInfo::Kind(InfoKind::Bridge),
                LinkInfo::Data(InfoData::Bond(Vec::new())),
            ]),
            KernelKind::Bridge {
                vlan_filtering: None
            }
        );
        assert_eq!(
            kind(vec![
                LinkInfo::Kind(InfoKind::MacVlan),
                LinkInfo::Data(InfoData::Bond(Vec::new())),
            ]),
            KernelKind::Macvlan { mode: None }
        );
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn addresses_read_by_their_own_end() {
        let mut message = AddressMessage::default();
        message.header.family = AddressFamily::Inet;
        message.header.prefix_len = 32;
        message.header.index = 3;
        message
            .attributes
            .push(AddressAttribute::Address(IpAddr::V4(Ipv4Addr::new(
                192, 0, 2, 2,
            ))));
        message
            .attributes
            .push(AddressAttribute::Local(IpAddr::V4(Ipv4Addr::new(
                192, 0, 2, 1,
            ))));
        message
            .attributes
            .push(AddressAttribute::Label("ppp0".to_owned()));
        let read = address(&message).expect("an address");
        assert_eq!(read.local, "192.0.2.1/32".parse().expect("a prefix"));
        assert_eq!(read.protocol, 0, "nobody said who made it");
        assert!(!read.failed);
        message.attributes.clear();
        assert_eq!(address(&message), None, "an address that says none");
        message
            .attributes
            .push(AddressAttribute::Address(IpAddr::V4(Ipv4Addr::new(
                192, 0, 2, 2,
            ))));
        message.header.prefix_len = 33;
        assert_eq!(address(&message), None, "a length no IPv4 prefix has");
        message.header.family = AddressFamily::Packet;
        assert_eq!(address(&message), None, "a family that is no IP family");
    }

    /// Verifies: REQ-NETLINK-6. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_address_whose_duplicate_detection_failed_reads_as_failed() {
        let mut message = AddressMessage::default();
        message.header.family = AddressFamily::Inet6;
        message.header.prefix_len = 64;
        message
            .attributes
            .push(AddressAttribute::Address(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
            ))));
        message.header.flags = AddressHeaderFlags::Dadfailed;
        assert!(
            address(&message).expect("an address").failed,
            "by the header"
        );
        // `IFA_FLAGS` says the flags whole, the header's eight bits beside.
        message
            .attributes
            .push(AddressAttribute::Flags(AddressFlags::Nodad));
        assert!(!address(&message).expect("an address").failed);
        message.header.flags = AddressHeaderFlags::empty();
        message.attributes.pop();
        message.attributes.push(AddressAttribute::Flags(
            AddressFlags::Dadfailed | AddressFlags::Permanent,
        ));
        assert!(
            address(&message).expect("an address").failed,
            "by IFA_FLAGS"
        );
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn routes_of_every_type_are_read_and_of_no_ip_family_passed_over() {
        let mut message = RouteMessage::default();
        message.header.address_family = AddressFamily::Inet6;
        // A route of another type holds its key all the same.
        message.header.kind = RouteType::BlackHole;
        assert_eq!(
            route(&message).map(|route| route.kind),
            Some(u8::from(RouteType::BlackHole)),
            "a blackhole, read with its type"
        );
        message.header.kind = RouteType::Unicast;
        message.header.table = 254;
        message
            .attributes
            .push(RouteAttribute::Preference(RoutePreference::Medium));
        let default = route(&message).expect("a default route");
        assert_eq!(default.destination, "::/0".parse().expect("a prefix"));
        assert_eq!(default.table, 254);
        message.header.destination_prefix_length = 129;
        message
            .attributes
            .push(RouteAttribute::Destination(RouteAddress::Inet6(
                Ipv6Addr::LOCALHOST,
            )));
        assert_eq!(route(&message), None, "a length no IPv6 prefix has");
        message.attributes = vec![RouteAttribute::Destination(RouteAddress::Other(vec![1, 2]))];
        assert_eq!(
            route(&message).map(|route| route.destination),
            Some("::/0".parse().expect("a prefix")),
            "a destination of no IP family says none"
        );
        message.attributes = vec![RouteAttribute::Via(RouteVia::Packet(vec![1, 2]))];
        assert_eq!(
            route(&message).map(|route| route.gateway),
            Some(None),
            "a router of no IP family (`RTA_VIA` of a link layer) says none"
        );
        message.header.address_family = AddressFamily::Mpls;
        assert_eq!(route(&message), None, "a family that is no IP family");
    }

    /// A route of either family -- a default route among them --, through
    /// a router of its own family or the other's (`RTA_VIA`) or on a link,
    /// of any type, table, metric and maker, naming a congestion control or
    /// none.
    fn written_routes() -> impl Strategy<Value = KernelRoute> {
        (
            prop_oneof![
                any::<u32>().prop_map(|bits| IpAddr::V4(Ipv4Addr::from(bits))),
                any::<u128>().prop_map(|bits| IpAddr::V6(Ipv6Addr::from(bits))),
            ],
            0_u8..=128,
            (any::<bool>(), any::<bool>()),
            any::<Option<u32>>(),
            any::<(u32, u32, u8, u8)>(),
            prop_oneof![
                Just(None),
                "[!-~]{1,15}".prop_map(|name| Congestion::named(&name)),
            ],
        )
            .prop_filter_map(
                "a prefix of its family",
                |(
                    address,
                    length,
                    (routed, crossed),
                    link,
                    (table, metric, protocol, kind),
                    congestion,
                )| {
                    let family = atomos_ip_address::Family::of(address);
                    // A default route says no destination, and is read as
                    // every address of its family.
                    let destination = if length == 0 {
                        atomos_ip_address::Prefix::every(family)
                    } else {
                        atomos_ip_address::Prefix::new(address, length).ok()?
                    };
                    // A router of the other family, at the same bits as far
                    // as they go.
                    let router = match (address, crossed) {
                        (IpAddr::V4(address), true) => {
                            IpAddr::V6(Ipv6Addr::from(u128::from(address.to_bits())))
                        }
                        (IpAddr::V6(address), true) => {
                            let low = address.to_bits() & u128::from(u32::MAX);
                            IpAddr::V4(Ipv4Addr::from(u32::try_from(low).unwrap_or_default()))
                        }
                        (address, false) => address,
                    };
                    Some(KernelRoute {
                        table,
                        destination,
                        gateway: routed.then_some(router),
                        link,
                        metric,
                        protocol,
                        kind,
                        congestion,
                    })
                },
            )
    }

    /// A rule of either family that asks a table, by a whole mark or none,
    /// passing over a prefix length or not, of any priority and maker.
    fn written_rules() -> impl Strategy<Value = KernelRule> {
        (
            any::<bool>(),
            any::<(u32, u32, u8)>(),
            any::<Option<u32>>(),
            any::<Option<u8>>(),
        )
            .prop_map(
                |(inet, (priority, table, protocol), mark, suppress)| KernelRule {
                    family: if inet { Family::Ipv4 } else { Family::Ipv6 },
                    priority,
                    table,
                    mark,
                    suppress_prefix_length: suppress,
                    protocol,
                },
            )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-6. Technique: property. Oracle: relation.
        /// A rule written is read back as it was, of the kind that asks a
        /// table by a whole mark at most: the writer and the reader are
        /// each other's inverse.
        #[test]
        fn a_rule_written_is_read_back_as_it_was(written in written_rules()) {
            prop_assert_eq!(
                rule(&super::rule_message(&written)),
                Some(ObservedRule::Marked(written))
            );
        }

        /// Verifies: REQ-NETLINK-6. Technique: property. Oracle: relation.
        /// A route written is read back as it was: the writer and the
        /// reader are each other's inverse.
        #[test]
        fn a_route_written_is_read_back_as_it_was(written in written_routes()) {
            prop_assert_eq!(u8::from(RouteType::Unicast), UNICAST);
            prop_assert_eq!(route(&route_message(&written)), Some(written));
        }
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification
    /// (rtnetlink(7): `RTA_METRICS` nests the route's metrics, `RTAX_CC_ALGO`
    /// the congestion control's name).
    #[test]
    fn a_route_s_congestion_control_is_read_from_its_metrics_alone() {
        let mut message = RouteMessage::default();
        message.header.address_family = AddressFamily::Inet;
        assert_eq!(
            route(&message).expect("a route").congestion,
            None,
            "none said"
        );
        // Other metrics, and no congestion control among them.
        message
            .attributes
            .push(RouteAttribute::Metrics(vec![RouteMetric::Mtu(1400)]));
        assert_eq!(route(&message).expect("a route").congestion, None, "an MTU");
        message.attributes = vec![RouteAttribute::Metrics(vec![
            RouteMetric::Mtu(1400),
            RouteMetric::CcAlgo("bbr".to_owned()),
        ])];
        let read = route(&message).expect("a route").congestion;
        assert_eq!(read, Some(Congestion::BBR));
        assert_eq!(
            read.map(|congestion| congestion.to_string()).as_deref(),
            Some("bbr")
        );
        // A name no kernel registers is not one a route holds.
        message.attributes = vec![RouteAttribute::Metrics(vec![RouteMetric::CcAlgo(
            "a-name-of-sixteen".to_owned(),
        )])];
        assert_eq!(route(&message).expect("a route").congestion, None);
    }

    /// Verifies: REQ-NETLINK-6. Technique: boundary. Oracle: specification
    /// (`TCP_CA_NAME_MAX`, 16 bytes with the zero that ends a name).
    #[test]
    fn a_congestion_control_s_name_is_one_to_fifteen_bytes() {
        assert_eq!(Congestion::named(""), None);
        let longest = "abcdefghijklmno";
        assert_eq!(longest.len(), LONGEST_CONGESTION_NAME);
        assert_eq!(
            Congestion::named(longest).map(|named| named.bytes().to_vec()),
            Some(longest.as_bytes().to_vec())
        );
        assert_eq!(Congestion::named("abcdefghijklmnop"), None);
        assert_eq!(
            Congestion::named("b").map(|named| named.bytes().len()),
            Some(1)
        );
        // Shown as the kernel holds it, any byte that is no printable ASCII
        // escaped, and as itself in a test's report.
        let named = Congestion::named("bbr\u{e9}").expect("a name of five bytes");
        assert_eq!(named.to_string(), "bbr\\xc3\\xa9");
        assert_eq!(format!("{named:?}"), "Congestion(bbr\\xc3\\xa9)");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-NETLINK-6. Technique: property. Oracle: invariant
        /// (a name held is the name given, byte for byte).
        #[test]
        fn every_name_of_one_to_fifteen_bytes_is_held_as_it_is(name in "[ -~]{1,15}") {
            let held = Congestion::named(&name).expect("a name within the bound");
            prop_assert_eq!(held.bytes(), name.as_bytes());
            prop_assert_eq!(Congestion::named(&name), Some(held));
        }
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
    #[test]
    fn rules_read_as_the_kernel_says_them() {
        let mut message = RuleMessage::default();
        message.header.family = AddressFamily::Inet;
        message.header.action = RuleAction::ToTable;
        message.header.table = 254;
        message.attributes = vec![
            RuleAttribute::SuppressPrefixLen(u32::MAX),
            RuleAttribute::FwMask(u32::MAX),
            RuleAttribute::L3MDev(false),
        ];
        let Some(ObservedRule::Marked(read)) = rule(&message) else {
            panic!("a rule that asks a table by no mark");
        };
        assert_eq!(read.table, 254);
        assert_eq!(read.priority, 0);
        assert_eq!(read.suppress_prefix_length, None, "-1 passes over nothing");
        assert_eq!(read.protocol, 0);
        // `fwmark 0/0xffffffff`: the kernel says the mask, and no mark of
        // nought; a rule that says neither selects by no mark.
        assert_eq!(read.mark, Some(0));
        message
            .attributes
            .retain(|attribute| !matches!(attribute, RuleAttribute::FwMask(_)));
        let Some(ObservedRule::Marked(unmarked)) = rule(&message) else {
            panic!("a rule that asks a table by no mark");
        };
        assert_eq!(unmarked.mark, None);
        message.attributes.push(RuleAttribute::FwMark(0x10));
        message.attributes.push(RuleAttribute::FwMask(u32::MAX));
        let Some(ObservedRule::Marked(marked)) = rule(&message) else {
            panic!("a rule that asks a table by a whole mark");
        };
        assert_eq!(marked.mark, Some(0x10));
        message.header.family = AddressFamily::Unspec;
        assert_eq!(rule(&message), None);
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_rule_that_selects_by_more_than_a_mark_is_said_as_wider() {
        let plain = || {
            let mut message = RuleMessage::default();
            message.header.family = AddressFamily::Inet;
            message.header.action = RuleAction::ToTable;
            message.attributes = vec![
                RuleAttribute::Priority(1001),
                RuleAttribute::Table(1001),
                RuleAttribute::Protocol(RouteProtocol::Other(167)),
            ];
            message
        };
        assert_eq!(
            rule(&plain()),
            Some(ObservedRule::Marked(KernelRule {
                family: Family::Ipv4,
                priority: 1001,
                table: 1001,
                mark: None,
                suppress_prefix_length: None,
                protocol: 167,
            }))
        );
        let mut changed: Vec<RuleMessage> = Vec::new();
        for header in 0..4 {
            let mut message = plain();
            match header {
                0 => message.header.action = RuleAction::Blackhole,
                1 => message.header.flags = RuleFlags::Invert,
                2 => message.header.src_len = 24,
                _ => message.header.dst_len = 24,
            }
            changed.push(message);
        }
        let mut message = plain();
        message.header.tos = 4;
        changed.push(message);
        for attribute in [
            RuleAttribute::Source(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            RuleAttribute::Destination(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            RuleAttribute::Iifname("lo".to_owned()),
            RuleAttribute::Oifname("lo".to_owned()),
            RuleAttribute::Goto(2000),
            RuleAttribute::TunId(7),
            RuleAttribute::L3MDev(true),
            RuleAttribute::FwMask(0xff),
            RuleAttribute::SuppressIfGroup(2),
            RuleAttribute::UidRange(RuleUidRange {
                start: 1000,
                end: 1999,
            }),
            RuleAttribute::IpProtocol(IpProtocol::Tcp),
            RuleAttribute::SourcePortRange(RulePortRange {
                start: 1024,
                end: 2047,
            }),
            RuleAttribute::DestinationPortRange(RulePortRange { start: 53, end: 53 }),
            RuleAttribute::Realm(RouteRealm {
                source: 1,
                destination: 2,
            }),
            // FRA_DSCP (25), which this reader does not know.
            RuleAttribute::Other(DefaultNla::new(25, vec![10])),
        ] {
            let mut message = plain();
            message.attributes.push(attribute);
            changed.push(message);
        }
        for message in changed {
            assert_eq!(
                rule(&message),
                Some(ObservedRule::Wider(WiderRule {
                    family: Family::Ipv4,
                    priority: 1001,
                    protocol: 167,
                })),
                "{message:?}"
            );
        }
    }

    /// One way a rule selects by more than a whole mark, or does other than
    /// ask a table (rtnetlink(7)'s `fib_rule_hdr`, `FRA_*`): in its header,
    /// or an attribute of each selector the kernel may say.
    fn widening() -> impl Strategy<Value = Widening> {
        prop_oneof![
            1 => prop_oneof![
                Just(RuleAction::Goto),
                Just(RuleAction::Blackhole),
                Just(RuleAction::Unreachable),
                Just(RuleAction::Prohibit),
            ]
            .prop_map(Widening::Action),
            1 => Just(Widening::Inverted),
            1 => (1u8..=128).prop_map(Widening::SourceLength),
            1 => (1u8..=128).prop_map(Widening::DestinationLength),
            1 => (1u8..=255).prop_map(Widening::TypeOfService),
            // Each of the fifteen attributes about as often as each way
            // the header departs.
            15 => prop_oneof![
                any::<u32>().prop_map(|address| RuleAttribute::Source(IpAddr::V4(address.into()))),
                any::<u32>()
                    .prop_map(|address| RuleAttribute::Destination(IpAddr::V4(address.into()))),
                "[a-z]{1,8}".prop_map(RuleAttribute::Iifname),
                "[a-z]{1,8}".prop_map(RuleAttribute::Oifname),
                any::<u32>().prop_map(RuleAttribute::Goto),
                any::<u64>().prop_map(RuleAttribute::TunId),
                Just(RuleAttribute::L3MDev(true)),
                (0..u32::MAX).prop_map(RuleAttribute::FwMask),
                any::<u32>().prop_map(RuleAttribute::SuppressIfGroup),
                (any::<u32>(), any::<u32>())
                    .prop_map(|(start, end)| RuleAttribute::UidRange(RuleUidRange { start, end })),
                any::<u8>().prop_map(|number| RuleAttribute::IpProtocol(IpProtocol::from(number))),
                (any::<u16>(), any::<u16>()).prop_map(|(start, end)| {
                    RuleAttribute::SourcePortRange(RulePortRange { start, end })
                }),
                (any::<u16>(), any::<u16>()).prop_map(|(start, end)| {
                    RuleAttribute::DestinationPortRange(RulePortRange { start, end })
                }),
                (any::<u16>(), any::<u16>()).prop_map(|(source, destination)| {
                    RuleAttribute::Realm(RouteRealm {
                        source,
                        destination,
                    })
                }),
                // Numbers past the last attribute this reader knows
                // (`FRA_DPORT_RANGE`, 24): `FRA_DSCP` and what comes after.
                (25u16..64).prop_map(|kind| RuleAttribute::Other(DefaultNla::new(kind, vec![1]))),
            ]
            .prop_map(Widening::Attribute),
        ]
    }

    /// How a generated rule departs from the Network Manager's kind.
    #[derive(Debug, Clone)]
    enum Widening {
        Action(RuleAction),
        Inverted,
        SourceLength(u8),
        DestinationLength(u8),
        TypeOfService(u8),
        Attribute(RuleAttribute),
    }

    /// What a rule of the Network Manager's kind says, as the kernel says
    /// it: its family, priority, table in the header and as an attribute,
    /// mark (with its whole mask, or the mask alone for mark 0), the
    /// longest prefix it passes over and its maker.
    type Marked = (bool, u32, u8, u32, Option<u32>, bool, u32, u8);

    fn marked() -> impl Strategy<Value = Marked> {
        (
            any::<bool>(),
            any::<u32>(),
            any::<u8>(),
            any::<u32>(),
            proptest::option::of(any::<u32>()),
            any::<bool>(),
            prop_oneof![Just(u32::MAX), 0u32..=128],
            any::<u8>(),
        )
    }

    /// The rule message `marked` says, `widening` applied where there is
    /// one, its attribute at `place` among the others.
    fn rule_message(
        (inet, priority, header_table, table, mark, masked, suppress, maker): Marked,
        widening: Option<Widening>,
        place: proptest::sample::Index,
    ) -> RuleMessage {
        let mut message = RuleMessage::default();
        message.header.family = if inet {
            AddressFamily::Inet
        } else {
            AddressFamily::Inet6
        };
        message.header.action = RuleAction::ToTable;
        message.header.table = header_table;
        message.attributes = vec![
            RuleAttribute::Priority(priority),
            RuleAttribute::Table(table),
            RuleAttribute::SuppressPrefixLen(suppress),
            RuleAttribute::Protocol(RouteProtocol::from(maker)),
        ];
        if let Some(mark) = mark {
            message.attributes.push(RuleAttribute::FwMark(mark));
        }
        if mark.is_some() || masked {
            message.attributes.push(RuleAttribute::FwMask(u32::MAX));
        }
        match widening {
            None => {}
            Some(Widening::Action(action)) => message.header.action = action,
            Some(Widening::Inverted) => message.header.flags = RuleFlags::Invert,
            Some(Widening::SourceLength(length)) => message.header.src_len = length,
            Some(Widening::DestinationLength(length)) => message.header.dst_len = length,
            Some(Widening::TypeOfService(tos)) => message.header.tos = tos,
            Some(Widening::Attribute(attribute)) => {
                let at = place.index(message.attributes.len() + 1);
                message.attributes.insert(at, attribute);
            }
        }
        message
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-6. Technique: property. Oracle: specification.
        /// Property: every rule of an IP family the kernel says is read,
        /// never missing -- of the Network Manager's kind, with every
        /// selector it has, exactly where it asks a table by a whole mark
        /// at most, and otherwise said to select by more --, with the
        /// family, priority and maker its message says (rtnetlink(7)'s
        /// `fib_rule_hdr`, `FRA_PRIORITY`, `FRA_PROTOCOL`, `FRA_FWMARK` and
        /// `FRA_FWMASK` as `fib_nl_fill_rule` writes them). Half the cases
        /// are of the kind, half depart from it in one way each.
        #[test]
        fn every_rule_the_kernel_holds_is_read_with_its_selectors_or_said_wider(
            said in marked(),
            widening in proptest::option::of(widening()),
            place in any::<proptest::sample::Index>(),
        ) {
            let (inet, priority, _, table, mark, masked, suppress, maker) = said;
            let family = if inet { Family::Ipv4 } else { Family::Ipv6 };
            let message = rule_message(said, widening.clone(), place);
            let Some(read) = rule(&message) else {
                return Err(TestCaseError::fail(format!(
                    "a rule of an IP family missing: {message:?}"
                )));
            };
            match (read, widening) {
                (ObservedRule::Marked(read), None) => {
                    prop_assert_eq!(read, KernelRule {
                        family,
                        priority,
                        table,
                        mark: mark.or(masked.then_some(0)),
                        suppress_prefix_length: u8::try_from(suppress).ok(),
                        protocol: maker,
                    });
                }
                (ObservedRule::Wider(read), Some(_)) => {
                    prop_assert_eq!(read, WiderRule { family, priority, protocol: maker });
                }
                (read, widening) => {
                    return Err(TestCaseError::fail(format!(
                        "{message:?} departs by {widening:?} and reads as {read:?}"
                    )));
                }
            }
            // Read with the other dumps, each rule once.
            let messages = [
                RouteNetlinkMessage::NewRule(message.clone()),
                RouteNetlinkMessage::NewRule(message),
            ];
            prop_assert_eq!(observed(messages.iter()).rules.len(), 2);
        }
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
    #[test]
    fn the_four_dumps_read_together() {
        let mut address_message = AddressMessage::default();
        address_message.header.family = AddressFamily::Inet6;
        address_message.header.prefix_len = 64;
        address_message
            .attributes
            .push(AddressAttribute::Address(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        let mut route_message = RouteMessage::default();
        route_message.header.address_family = AddressFamily::Inet;
        route_message.header.kind = RouteType::Unicast;
        let mut rule_message = RuleMessage::default();
        rule_message.header.family = AddressFamily::Inet6;
        rule_message.header.action = RuleAction::ToTable;
        let messages = [
            RouteNetlinkMessage::NewLink(named("lo", Vec::new())),
            RouteNetlinkMessage::NewAddress(address_message),
            RouteNetlinkMessage::NewRoute(route_message),
            RouteNetlinkMessage::NewRule(rule_message),
            RouteNetlinkMessage::DelLink(named("gone", Vec::new())),
        ];
        let read = observed(messages.iter());
        assert_eq!(read.links.len(), 1);
        assert_eq!(read.link("lo").map(|link| link.index), Some(2));
        assert_eq!(read.indexed(2).map(|link| link.name.as_str()), Some("lo"));
        assert_eq!(read.link("gone"), None, "a link taken away is none");
        assert_eq!(read.indexed(3), None);
        assert_eq!(read.addresses.len(), 1);
        assert_eq!(read.routes.len(), 1);
        assert_eq!(read.rules.len(), 1);
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_neighbour_reads_with_its_link_layer_address_where_it_has_one() {
        // Specification: rtnetlink(7)'s `ndmsg` and `NDA_DST`, `NDA_LLADDR`.
        let mut message = NeighbourMessage::default();
        message.header.family = AddressFamily::Inet6;
        message.header.ifindex = 4;
        message.header.state = NeighbourState::Reachable;
        message.attributes = vec![
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(Ipv6Addr::new(
                0xfe80, 0, 0, 0, 0, 0, 0, 1,
            ))),
            NeighbourAttribute::LinkLayerAddress(vec![2, 0, 0, 0, 0, 1]),
            NeighbourAttribute::Probes(3),
        ];
        assert_eq!(
            neighbour(&message),
            Some(KernelNeighbour {
                link: 4,
                address: "fe80::1".parse().expect("an address"),
                link_layer: Some(vec![2, 0, 0, 0, 0, 1]),
                state: NeighbourState::Reachable,
            })
        );
        // One still being resolved has no link-layer address yet.
        message.header.family = AddressFamily::Inet;
        message.header.state = NeighbourState::Incomplete;
        message.attributes = vec![NeighbourAttribute::Destination(NeighbourAddress::Inet(
            Ipv4Addr::new(192, 0, 2, 1),
        ))];
        let resolving = neighbour(&message).expect("a neighbour");
        assert_eq!(resolving.address, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(resolving.link_layer, None);
        assert_eq!(resolving.state, NeighbourState::Incomplete);
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_neighbour_of_no_ip_family_or_without_an_address_is_none() {
        let mut message = NeighbourMessage::default();
        message.header.family = AddressFamily::Bridge;
        message.attributes = vec![NeighbourAttribute::LinkLayerAddress(vec![2, 0, 0, 0, 0, 1])];
        assert_eq!(neighbour(&message), None, "a bridge's forwarding entry");
        message.header.family = AddressFamily::Inet;
        assert_eq!(neighbour(&message), None, "no IP address");
        message.attributes = vec![NeighbourAttribute::Destination(NeighbourAddress::Other(
            vec![1, 2],
        ))];
        assert_eq!(neighbour(&message), None, "an address of no IP family");
        // A neighbour message says nothing of the four dumps' objects.
        assert_eq!(
            observed([RouteNetlinkMessage::NewNeighbour(message)].iter()),
            super::Observed::default()
        );
    }

    /// Verifies: REQ-NETLINK-3, REQ-NETLINK-6. Technique: partition. Oracle: specification.
    /// The fuzz target's seeds read as the kernel's answers they stand
    /// for, so that its runs start from what the kernel says -- a route's
    /// congestion control among them.
    #[test]
    fn the_fuzzers_seeds_are_read() {
        let seed = |name: &str| {
            let datagram = std::fs::read(format!(
                "{}/../../fuzz/corpus/read_route_netlink/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("a seed");
            // The seeds answer request 1, the first a socket makes.
            let mut answer = Requests::default()
                .framed(RouteNetlinkMessage::GetLink(LinkMessage::default()), 0)
                .answer();
            let mut messages = Vec::new();
            let outcome = answer.read(&datagram, |message| messages.push(message));
            (outcome, observed(messages.iter()))
        };
        let (outcome, links) = seed("links.bin");
        assert_eq!(outcome.expect("read"), Heard::Dumped);
        assert_eq!(links.link("lan_a").map(|link| link.master), Some(Some(7)));
        let (_, addresses) = seed("addresses.bin");
        assert!(addresses.addresses[0].failed);
        let (_, routes) = seed("routes-and-rules.bin");
        assert_eq!((routes.routes.len(), routes.rules.len()), (1, 1));
        // A name of fifteen bytes is held; one of sixteen, more than the
        // kernel's `TCP_CA_NAME_MAX` holds, is none, the route read still.
        let (outcome, named) = seed("routes-naming-congestion.bin");
        assert_eq!(outcome.expect("read"), Heard::Dumped);
        assert_eq!(
            named
                .routes
                .iter()
                .map(|route| (route.destination.to_string(), route.table, route.congestion))
                .collect::<Vec<_>>(),
            [
                (
                    "0.0.0.0/0".to_owned(),
                    1001,
                    Congestion::named("abcdefghijklmno")
                ),
                ("198.51.100.0/24".to_owned(), 1001, None),
            ]
        );
        let (outcome, _) = seed("refused.bin");
        assert_eq!(outcome.expect_err("refused").errno(), Some(17));
    }

    /// A link that is a port of a bridge, with `data` as its port's.
    fn ported(data: Vec<InfoBridgePort>) -> LinkMessage {
        let mut message = LinkMessage::default();
        message.header.index = 5;
        message
            .attributes
            .push(LinkAttribute::IfName("lan_a".to_owned()));
        message.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Veth),
            LinkInfo::PortKind(InfoPortKind::Bridge),
            LinkInfo::PortData(InfoPortData::BridgePort(data)),
        ]));
        message
    }

    /// Verifies: REQ-NETLINK-26. Technique: partition. Oracle: specification.
    /// A port's flags are read where its master is a bridge, each as said;
    /// a link of no bridge has none, and a bond's member is no bridge's port.
    #[test]
    fn a_bridge_port_s_flags_are_read_where_it_is_one() {
        let port = link(&ported(vec![
            InfoBridgePort::Learning(false),
            InfoBridgePort::UnicastFlood(true),
            InfoBridgePort::MulticastFlood(false),
            InfoBridgePort::BroadcastFlood(true),
            InfoBridgePort::Isolated(true),
            InfoBridgePort::Locked(true),
            InfoBridgePort::Mab(false),
            InfoBridgePort::NeighSupress(true),
            InfoBridgePort::MulticastMaxGroups(64),
            InfoBridgePort::FastLeave(true),
            InfoBridgePort::Cost(100),
        ]))
        .expect("a link");
        assert_eq!(
            port.port,
            Some(BridgePort {
                learning: Some(false),
                unicast_flood: Some(true),
                multicast_flood: Some(false),
                broadcast_flood: Some(true),
                isolated: Some(true),
                locked: Some(true),
                mab: Some(false),
                neighbour_suppression: Some(true),
                multicast_groups_most: Some(64),
                fast_leave: Some(true),
            })
        );
        assert_eq!(port.kind, KernelKind::Veth);
        assert_eq!(
            link(&ported(vec![])).expect("a link").port,
            Some(BridgePort::default())
        );
        let mut bonded = ported(vec![]);
        bonded.attributes[1] =
            LinkAttribute::LinkInfo(vec![LinkInfo::PortKind(InfoPortKind::Bond)]);
        assert_eq!(link(&bonded).expect("a link").port, None);
        let mut data_alone = ported(vec![]);
        data_alone.attributes[1] =
            LinkAttribute::LinkInfo(vec![LinkInfo::PortData(InfoPortData::BridgePort(vec![
                InfoBridgePort::Learning(true),
            ]))]);
        assert_eq!(link(&data_alone).expect("a link").port, None);
    }

    /// Verifies: REQ-NETLINK-26. Technique: partition. Oracle: specification.
    /// Setting a port's flags: `RTM_NEWLINK` of the port with the bridge's
    /// port data, the flags said and no other.
    #[test]
    fn a_bridge_port_s_flags_are_set_by_its_port_data() {
        let flags = BridgePort {
            learning: Some(false),
            isolated: Some(true),
            multicast_groups_most: Some(8),
            ..BridgePort::default()
        };
        let RouteNetlinkMessage::NewLink(message) = set_bridge_port(5, &flags) else {
            panic!("RTM_NEWLINK");
        };
        assert_eq!(message.header.index, 5);
        assert_eq!(
            message.attributes,
            [LinkAttribute::LinkInfo(vec![
                LinkInfo::PortKind(InfoPortKind::Bridge),
                LinkInfo::PortData(InfoPortData::BridgePort(vec![
                    InfoBridgePort::Learning(false),
                    InfoBridgePort::Isolated(true),
                    InfoBridgePort::MulticastMaxGroups(8),
                ])),
            ])]
        );
        // What is set is read back as set.
        let mut back = message.clone();
        back.attributes
            .push(LinkAttribute::IfName("lan_a".to_owned()));
        assert_eq!(link(&back).expect("a link").port, Some(flags));
        let every = BridgePort {
            learning: Some(true),
            unicast_flood: Some(true),
            multicast_flood: Some(true),
            broadcast_flood: Some(true),
            isolated: Some(true),
            locked: Some(true),
            mab: Some(true),
            neighbour_suppression: Some(true),
            multicast_groups_most: Some(1),
            fast_leave: Some(true),
        };
        let RouteNetlinkMessage::NewLink(mut message) = set_bridge_port(5, &every) else {
            panic!("RTM_NEWLINK");
        };
        message
            .attributes
            .push(LinkAttribute::IfName("lan_a".to_owned()));
        assert_eq!(link(&message).expect("a link").port, Some(every));
    }

    /// A message of the bridge family's dump with `infos`.
    fn bridged(infos: &[(BridgeVlanInfoFlags, u16)]) -> LinkMessage {
        let mut message = LinkMessage::default();
        message.header.interface_family = AddressFamily::Bridge;
        message.header.index = 5;
        message.attributes.push(LinkAttribute::AfSpecBridge(
            infos
                .iter()
                .map(|(flags, vid)| {
                    AfSpecBridge::VlanInfo(BridgeVlanInfo {
                        flags: *flags,
                        vid: *vid,
                    })
                })
                .collect(),
        ));
        message
    }

    /// Verifies: REQ-NETLINK-26. Technique: partition, boundary. Oracle: specification.
    /// A port's VLANs, one by one and in ranges, each with its PVID and
    /// untagged flags; a range that does not close, or opens within
    /// another, or runs backwards, is refused as malformed.
    #[test]
    fn a_port_s_vlans_are_read_one_by_one_and_in_ranges() {
        use BridgeVlanInfoFlags as F;
        let vlans = port_vlans(&bridged(&[
            (F::Pvid | F::Untagged, 1),
            (F::RangeBegin, 10),
            (F::RangeEnd, 12),
            (F::Untagged | F::RangeBegin, 20),
            (F::Untagged | F::RangeEnd, 20),
        ]))
        .expect("well formed")
        .expect("a port's");
        assert_eq!(vlans.index, 5);
        let tagged = VlanMembership::default();
        let untagged = VlanMembership {
            pvid: false,
            untagged: true,
        };
        assert_eq!(
            vlans.vlans,
            BTreeMap::from([
                (
                    1,
                    VlanMembership {
                        pvid: true,
                        untagged: true
                    }
                ),
                (10, tagged),
                (11, tagged),
                (12, tagged),
                (20, untagged),
            ])
        );
        for broken in [
            &[(F::RangeBegin, 10)][..],
            &[(F::RangeEnd, 10)],
            &[(F::RangeBegin, 10), (F::RangeBegin, 11), (F::RangeEnd, 12)],
            &[(F::RangeBegin, 10), (F::empty(), 11)],
            &[(F::RangeBegin, 12), (F::RangeEnd, 10)],
        ] {
            assert_eq!(port_vlans(&bridged(broken)), Err(Malformed), "{broken:?}");
        }
        let mut unspec = bridged(&[(F::empty(), 1)]);
        unspec.header.interface_family = AddressFamily::Unspec;
        assert_eq!(
            port_vlans(&unspec),
            Ok(None),
            "no message of the bridge family"
        );
        let mut other = bridged(&[]);
        other
            .attributes
            .push(LinkAttribute::IfName("br0".to_owned()));
        other
            .attributes
            .push(LinkAttribute::AfSpecBridge(vec![AfSpecBridge::Mode(
                netlink_packet_route::link::BridgeMode::Vepa,
            )]));
        assert_eq!(
            port_vlans(&other).map(|port| port.map(|port| port.vlans.len())),
            Ok(Some(0))
        );
    }

    /// Verifies: REQ-NETLINK-26. Technique: partition. Oracle: specification.
    /// The dump of the bridge family asks the VLANs in ranges; a VLAN is
    /// added by `RTM_SETLINK` and taken away by `RTM_DELLINK` of the
    /// bridge family, to the bridge's own where asked (`BRIDGE_FLAGS_SELF`).
    #[test]
    fn the_vlans_are_dumped_added_and_taken_away_in_the_bridge_family() {
        let RouteNetlinkMessage::GetLink(dump) = bridge_vlans() else {
            panic!("RTM_GETLINK");
        };
        assert_eq!(dump.header.interface_family, AddressFamily::Bridge);
        assert_eq!(
            dump.attributes,
            [LinkAttribute::ExtMask(vec![
                LinkExtentMask::BrvlanCompressed
            ])]
        );
        let pvid = VlanMembership {
            pvid: true,
            untagged: true,
        };
        let RouteNetlinkMessage::SetLink(added) = add_vlan(5, 7, pvid, false) else {
            panic!("RTM_SETLINK");
        };
        assert_eq!(
            (added.header.interface_family, added.header.index),
            (AddressFamily::Bridge, 5)
        );
        assert_eq!(
            port_vlans(&added).map(|port| port.map(|port| port.vlans)),
            Ok(Some(BTreeMap::from([(7, pvid)])))
        );
        let RouteNetlinkMessage::SetLink(own) = add_vlan(3, 7, VlanMembership::default(), true)
        else {
            panic!("RTM_SETLINK");
        };
        assert_eq!(
            own.attributes,
            [LinkAttribute::AfSpecBridge(vec![
                AfSpecBridge::Flags(BridgeFlag::LowerDev),
                AfSpecBridge::VlanInfo(BridgeVlanInfo {
                    flags: BridgeVlanInfoFlags::empty(),
                    vid: 7
                }),
            ])]
        );
        let RouteNetlinkMessage::DelLink(removed) = remove_vlan(5, 7, false) else {
            panic!("RTM_DELLINK");
        };
        assert_eq!(
            port_vlans(&removed).map(|port| port.map(|port| port.vlans)),
            Ok(Some(BTreeMap::from([(7, VlanMembership::default())])))
        );
    }

    /// Verifies: M3.170 (`sockets-attributed` broken on every image that
    /// carries it, its device made and taken away by the test daemon).
    /// Technique: partition (the device made; the device taken away).
    /// Oracle: rtnetlink(7) and the kernel's `vxlan` attributes
    /// (`IFLA_VXLAN_ID`, `IFLA_VXLAN_PORT`, `IFLA_VXLAN_LOCAL`), as
    /// `ip link add <name> up type vxlan id <id> dstport <port> local
    /// 127.0.0.1` asks them.
    #[test]
    fn a_vxlan_device_is_asked_as_ip_link_would_ask_it() {
        let RouteNetlinkMessage::NewLink(made) = add_vxlan("atomos-broken", 4242, 4799) else {
            panic!("a new link");
        };
        assert_eq!(made.header.flags, LinkFlags::Up);
        assert_eq!(made.header.change_mask, LinkFlags::Up);
        assert_eq!(
            made.attributes,
            [
                LinkAttribute::IfName("atomos-broken".to_owned()),
                LinkAttribute::LinkInfo(vec![
                    LinkInfo::Kind(InfoKind::Vxlan),
                    LinkInfo::Data(InfoData::Vxlan(vec![
                        InfoVxlan::Id(4242),
                        InfoVxlan::Port(4799),
                        InfoVxlan::Local(Ipv4Addr::LOCALHOST),
                    ])),
                ]),
            ]
        );
        let RouteNetlinkMessage::DelLink(gone) = remove_link("atomos-broken") else {
            panic!("a link taken away");
        };
        assert_eq!(
            gone.attributes,
            [LinkAttribute::IfName("atomos-broken".to_owned())]
        );
    }
}

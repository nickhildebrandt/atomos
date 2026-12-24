// SPDX-License-Identifier: Apache-2.0

//! The route family (rtnetlink(7)), typed: the links, addresses, routes,
//! rules and neighbours the kernel has, as it says them in a dump or an
//! announcement -- the one reading of the route family's messages
//! ([`RouteNetlinkMessage`]) that the Network Manager compares with its
//! plan and every other reader of the kernel's network shows (decision
//! 0312).
//!
//! What is read of each object is what a reader of atomos asks of it
//! today; a reader that needs more widens the object here, never beside it.
//! Every object the kernel says is read, none passed over for what a reader
//! does with it: a routing rule that selects by more than a whole mark, or
//! does other than ask a table, is said as such ([`ObservedRule::Wider`]),
//! and which rules are the Network Manager's to compare is its reconciler's
//! choice. A bond's or a macvlan link's mode is said in the plan's words,
//! so that a mode the plan has no word for reads as unsaid.

mod asked;
mod message;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use atomos_ip_address::{Family, Prefix};
use atomos_network_plan::{BondMode, MacvlanMode};

use crate::attributes::{self, Malformed, Overlong, Writer};
use crate::family;

pub use self::asked::{every_address, link_indexed, link_named};
pub use self::message::{
    AddressMessage, LinkMessage, NeighbourMessage, RouteMessage, RouteNetlinkMessage, RuleMessage,
    address_attribute, bond, bond_port, bridge, bridge_port, bridge_specific, inet, ip_address,
    link_attribute, link_flags, link_information, link_type, macvlan, neighbour_attribute,
    route_attribute, rule_attribute, veth, vlan, vxlan, xdp,
};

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
pub const UNICAST: u8 = route_attribute::UNICAST;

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
    /// Its hardware address (`IFLA_ADDRESS`), where it is one of Ethernet's
    /// six octets: what a frame it sends comes from.
    pub hardware: Option<[u8; 6]>,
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
    pub state: OperationalState,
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
    /// Its hardware address (`IFLA_ADDRESS`): six bytes of Ethernet, the
    /// length of its link layer's otherwise; none where the kernel said
    /// none, as of a link with no link layer's address.
    pub address: Option<Vec<u8>>,
    /// The hardware address it came with (`IFLA_PERM_ADDRESS`), which a
    /// change of [`KernelLink::address`] leaves; none where its driver
    /// says none.
    pub permanent_address: Option<Vec<u8>>,
    /// The hardware address a bond holds it by, the one it had when the
    /// bond took it (`IFLA_BOND_SLAVE_PERM_HWADDR`, in its data as a bond's
    /// port); none where no bond holds it.
    pub bond_address: Option<Vec<u8>>,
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
/// (`ifi_type`, [`link_type`]).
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

impl Framing {
    /// The framing a link's type (`ifi_type`) says.
    fn of(link_type: u16) -> Self {
        match link_type {
            link_type::ETHERNET => Self::Ethernet,
            link_type::PPP => Self::Ppp,
            _ => Self::Other,
        }
    }
}

/// The most bytes a hardware address has (`MAX_ADDR_LEN`,
/// `include/linux/netdevice.h`): one the kernel says longer, or empty, is
/// no address.
const HARDWARE_ADDRESS_MOST: usize = 32;

/// `value` as a hardware address: one to [`HARDWARE_ADDRESS_MOST`] bytes.
fn hardware_address(value: &[u8]) -> Result<Vec<u8>, Malformed> {
    if value.is_empty() || value.len() > HARDWARE_ADDRESS_MOST {
        return Err(Malformed);
    }
    Ok(value.to_vec())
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

    /// The number `IFLA_INET_CONF` holds it under (`IPV4_DEVCONF_*`): the
    /// attribute's type it is written by, and one more than its place in
    /// the array it is read from.
    #[must_use]
    pub const fn number(self) -> u16 {
        match self {
            Self::ProxyArp => inet::PROXY_ARP,
            Self::AcceptRedirects => inet::ACCEPT_REDIRECTS,
            Self::SecureRedirects => inet::SECURE_REDIRECTS,
            Self::SendRedirects => inet::SEND_REDIRECTS,
            Self::RpFilter => inet::RP_FILTER,
            Self::PromoteSecondaries => inet::PROMOTE_SECONDARIES,
            Self::ProxyArpPvlan => inet::PROXY_ARP_PVLAN,
            Self::IgnoreRoutesWithLinkdown => inet::IGNORE_ROUTES_WITH_LINKDOWN,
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
    /// What `data` -- a bridge port's `IFLA_INFO_SLAVE_DATA` -- says.
    fn read(data: &[u8]) -> Result<Self, Malformed> {
        let mut port = Self::default();
        for attribute in attributes::read(data)? {
            let flag = || attribute.u8().map(|on| Some(on != 0));
            match attribute.kind {
                bridge_port::LEARNING => port.learning = flag()?,
                bridge_port::UNICAST_FLOOD => port.unicast_flood = flag()?,
                bridge_port::MULTICAST_FLOOD => port.multicast_flood = flag()?,
                bridge_port::BROADCAST_FLOOD => port.broadcast_flood = flag()?,
                bridge_port::ISOLATED => port.isolated = flag()?,
                bridge_port::LOCKED => port.locked = flag()?,
                bridge_port::MAB => port.mab = flag()?,
                bridge_port::NEIGHBOUR_SUPPRESSION => port.neighbour_suppression = flag()?,
                bridge_port::MULTICAST_GROUPS_MOST => {
                    port.multicast_groups_most = Some(attribute.u32()?);
                }
                bridge_port::FAST_LEAVE => port.fast_leave = flag()?,
                _ => {}
            }
        }
        Ok(port)
    }

    /// The flags it says, as the kernel takes them.
    fn write(&self, writer: &mut Writer) {
        let flags = [
            (bridge_port::LEARNING, self.learning),
            (bridge_port::UNICAST_FLOOD, self.unicast_flood),
            (bridge_port::MULTICAST_FLOOD, self.multicast_flood),
            (bridge_port::BROADCAST_FLOOD, self.broadcast_flood),
            (bridge_port::ISOLATED, self.isolated),
            (bridge_port::LOCKED, self.locked),
            (bridge_port::MAB, self.mab),
            (
                bridge_port::NEIGHBOUR_SUPPRESSION,
                self.neighbour_suppression,
            ),
        ];
        for (kind, on) in flags {
            if let Some(on) = on {
                writer.u8(kind, u8::from(on));
            }
        }
        if let Some(most) = self.multicast_groups_most {
            writer.u32(bridge_port::MULTICAST_GROUPS_MOST, most);
        }
        if let Some(on) = self.fast_leave {
            writer.u8(bridge_port::FAST_LEAVE, u8::from(on));
        }
    }
}

/// The request that makes the bridge of index `index` filter its ports'
/// frames by VLAN, or not (`vlan_filtering`), and learns the source of a
/// link-local frame, or not (`link_local_learning`), leaving the rest as it
/// is: `RTM_NEWLINK` of an existing link with its kind and
/// [`bridge_options`], as `ip link set ... type bridge vlan_filtering ...
/// no_linklocal_learn ...` asks it -- `RTM_SETLINK` does not read a link's
/// information. Sent without `NLM_F_CREATE`.
///
/// # Errors
///
/// None in practice: [`Overlong`] where the attributes could not be framed,
/// which two options of a few bytes each never are.
pub fn set_bridge(
    index: u32,
    vlan_filtering: bool,
    link_local_learning: bool,
) -> Result<RouteNetlinkMessage, Overlong> {
    let mut writer = Writer::new();
    writer.nest(link_attribute::INFORMATION, |information| {
        information.string(link_information::KIND, "bridge");
        information.nest(link_information::DATA, |data| {
            bridge_options(data, vlan_filtering, link_local_learning);
        });
    });
    Ok(RouteNetlinkMessage::NewLink(LinkMessage {
        index,
        attributes: writer.bytes()?.into_vec(),
        ..LinkMessage::default()
    }))
}

/// A bridge's options the reconciler writes, into its data, `data`:
/// `IFLA_BR_VLAN_FILTERING`, and `IFLA_BR_MULTI_BOOLOPT` (`struct
/// br_boolopt_multi`: the options' values, then the mask of those set) with
/// `BR_BOOLOPT_NO_LL_LEARN` alone in its mask -- every other boolean option
/// left as it is.
pub fn bridge_options(data: &mut Writer, vlan_filtering: bool, link_local_learning: bool) {
    let no_learning = bridge::NO_LINK_LOCAL_LEARNING;
    let value: u32 = if link_local_learning { 0 } else { no_learning };
    let mut options = value.to_ne_bytes().to_vec();
    options.extend_from_slice(&no_learning.to_ne_bytes());
    data.u8(bridge::VLAN_FILTERING, u8::from(vlan_filtering))
        .put(bridge::BOOLEAN_OPTIONS, &options);
}

/// The request that sets the flags `port` says of the bridge port of
/// index `index`, leaving the rest as they are: `RTM_NEWLINK` of an
/// existing link with its port's data (`IFLA_INFO_SLAVE_DATA`), as `ip
/// link set ... type bridge_slave` asks it -- `RTM_SETLINK` does not read
/// a link's information. Sent without `NLM_F_CREATE`.
///
/// # Errors
///
/// None in practice: [`Overlong`] where the attributes could not be framed,
/// which ten flags of a few bytes each never are.
pub fn set_bridge_port(index: u32, port: &BridgePort) -> Result<RouteNetlinkMessage, Overlong> {
    let mut writer = Writer::new();
    writer.nest(link_attribute::INFORMATION, |information| {
        information.string(link_information::PORT_KIND, "bridge");
        information.nest(link_information::PORT_DATA, |data| port.write(data));
    });
    Ok(RouteNetlinkMessage::NewLink(LinkMessage {
        index,
        attributes: writer.bytes()?.into_vec(),
        ..LinkMessage::default()
    }))
}

/// The request that sets `settings` of the IPv4 configuration of the link
/// of index `index`, each to its value, leaving the rest as they are:
/// `RTM_SETLINK` with `IFLA_AF_SPEC`, `AF_INET`, `IFLA_INET_CONF` nested,
/// one attribute a setting by its number -- a value of nought said as any
/// other (`inet_set_link_af`). The kernel takes all of them or none
/// (`inet_validate_link_af` reads each before one is set).
///
/// # Errors
///
/// [`Overlong`] for more settings than an attribute can hold, which the
/// eight there are never make.
pub fn set_inet(
    index: u32,
    settings: &[(InetSetting, u32)],
) -> Result<RouteNetlinkMessage, Overlong> {
    let mut writer = Writer::new();
    writer.nest(link_attribute::FAMILY_SPECIFIC, |by_family| {
        by_family.nest(u16::from(family::INET), |version_four| {
            version_four.nest(inet::CONFIGURATION, |values| {
                for (setting, value) in settings {
                    values.u32(setting.number(), *value);
                }
            });
        });
    });
    Ok(RouteNetlinkMessage::SetLink(LinkMessage {
        index,
        attributes: writer.bytes()?.into_vec(),
        ..LinkMessage::default()
    }))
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
/// multicast -- which no reader of atomos asks yet.
///
/// # Errors
///
/// None in practice: [`Overlong`] where the attributes could not be framed,
/// which one number never is.
pub fn bridge_vlans() -> Result<RouteNetlinkMessage, Overlong> {
    let mut writer = Writer::new();
    writer.u32(
        link_attribute::EXTENSION_MASK,
        bridge_specific::VLANS_IN_RANGES,
    );
    Ok(RouteNetlinkMessage::GetLink(LinkMessage {
        family: family::BRIDGE,
        attributes: writer.bytes()?.into_vec(),
        ..LinkMessage::default()
    }))
}

/// The VLANs `message` -- of the bridge family's dump -- says of its link;
/// none for a message of another family. A range (`RANGE_BEGIN` to
/// `RANGE_END`) is each of its VLANs.
///
/// # Errors
///
/// [`Malformed`] for a VLAN's information of another size than its
/// `struct bridge_vlan_info`, and a range that does not close, closes
/// before it opens, opens again before it closes or runs backwards: a
/// port's VLANs are read whole or refused, never read as fewer (decision
/// 0121).
pub fn port_vlans(message: &LinkMessage) -> Result<Option<PortVlans>, Malformed> {
    if message.family != family::BRIDGE {
        return Ok(None);
    }
    let mut vlans = BTreeMap::new();
    let mut open: Option<(u16, VlanMembership)> = None;
    for attribute in attributes::read(&message.attributes)? {
        if attribute.kind != link_attribute::FAMILY_SPECIFIC {
            continue;
        }
        for spec in attributes::read(attribute.value)? {
            if spec.kind != bridge_specific::VLAN_INFORMATION {
                continue;
            }
            let [f0, f1, v0, v1] = <[u8; 4]>::try_from(spec.value).map_err(|_| Malformed)?;
            let flags = u16::from_ne_bytes([f0, f1]);
            let vid = u16::from_ne_bytes([v0, v1]);
            let membership = VlanMembership {
                pvid: flags & bridge_specific::PVID != 0,
                untagged: flags & bridge_specific::UNTAGGED != 0,
            };
            if flags & bridge_specific::RANGE_BEGIN != 0 {
                if open.is_some() {
                    return Err(Malformed);
                }
                open = Some((vid, membership));
            } else if flags & bridge_specific::RANGE_END != 0 {
                let (first, membership) = open.take().ok_or(Malformed)?;
                if first > vid {
                    return Err(Malformed);
                }
                vlans.extend((first..=vid).map(|vid| (vid, membership)));
            } else {
                if open.is_some() {
                    return Err(Malformed);
                }
                vlans.insert(vid, membership);
            }
        }
    }
    if open.is_some() {
        return Err(Malformed);
    }
    Ok(Some(PortVlans {
        index: message.index,
        vlans,
    }))
}

/// The request that makes the link of index `index` -- a bridge's port, or
/// the bridge itself, where `own` -- a member of each VLAN of `vlans` as it
/// says (`RTM_SETLINK` of the bridge family with one
/// `IFLA_BRIDGE_VLAN_INFO` a VLAN, as `bridge vlan add` asks each); a
/// member already is made one as said. The kernel takes them in order, and
/// one it refuses leaves those before it taken (`br_afspec`).
///
/// # Errors
///
/// [`Overlong`] where the attributes could not be framed: more VLANs than
/// one attribute's length can say, far more than the 4094 there are.
pub fn add_vlans(
    index: u32,
    vlans: &BTreeMap<u16, VlanMembership>,
    own: bool,
) -> Result<RouteNetlinkMessage, Overlong> {
    let infos = vlans.iter().map(|(vid, membership)| {
        let mut flags = 0;
        if membership.pvid {
            flags |= bridge_specific::PVID;
        }
        if membership.untagged {
            flags |= bridge_specific::UNTAGGED;
        }
        (*vid, flags)
    });
    Ok(RouteNetlinkMessage::SetLink(vlan_message(
        index, infos, own,
    )?))
}

/// The request that takes the link of index `index` out of each VLAN of
/// `vids` (`RTM_DELLINK` of the bridge family, one `IFLA_BRIDGE_VLAN_INFO`
/// a VLAN, as `bridge vlan del` asks each).
///
/// # Errors
///
/// As [`add_vlans`].
pub fn remove_vlans(
    index: u32,
    vids: &BTreeSet<u16>,
    own: bool,
) -> Result<RouteNetlinkMessage, Overlong> {
    let infos = vids.iter().map(|vid| (*vid, 0));
    Ok(RouteNetlinkMessage::DeleteLink(vlan_message(
        index, infos, own,
    )?))
}

/// The request that makes the link `name`, a VXLAN device of network
/// identifier `identifier` whose UDP socket the kernel holds at `port` on
/// the loopback, and brings it up (`RTM_NEWLINK` with its kind and data:
/// `IFLA_VXLAN_ID`, `IFLA_VXLAN_PORT`, `IFLA_VXLAN_LOCAL`), as `ip link add
/// <name> up type vxlan id <identifier> dstport <port> local 127.0.0.1`
/// asks it. Sent with `NLM_F_CREATE` and `NLM_F_EXCL`.
///
/// # Errors
///
/// [`Overlong`] for a name longer than an attribute's length can say,
/// which no link's name is.
pub fn add_vxlan(name: &str, identifier: u32, port: u16) -> Result<RouteNetlinkMessage, Overlong> {
    let mut writer = Writer::new();
    writer.string(link_attribute::NAME, name);
    writer.nest(link_attribute::INFORMATION, |information| {
        information.string(link_information::KIND, "vxlan");
        information.nest(link_information::DATA, |data| {
            data.u32(vxlan::ID, identifier)
                .put(vxlan::PORT, &port.to_be_bytes())
                .put(vxlan::LOCAL, &Ipv4Addr::LOCALHOST.octets());
        });
    });
    Ok(RouteNetlinkMessage::NewLink(LinkMessage {
        flags: link_flags::UP,
        change: link_flags::UP,
        attributes: writer.bytes()?.into_vec(),
        ..LinkMessage::default()
    }))
}

/// The request that takes the link `name` away (`RTM_DELLINK` by its
/// name, `IFLA_IFNAME`), as `ip link del <name>` asks it.
///
/// # Errors
///
/// As [`add_vxlan`].
pub fn remove_link(name: &str) -> Result<RouteNetlinkMessage, Overlong> {
    let mut writer = Writer::new();
    writer.string(link_attribute::NAME, name);
    Ok(RouteNetlinkMessage::DeleteLink(LinkMessage {
        attributes: writer.bytes()?.into_vec(),
        ..LinkMessage::default()
    }))
}

/// A link message of the bridge family about VLANs of a link, each with
/// its flags: to the bridge's own VLANs where `own` (`BRIDGE_FLAGS_SELF`),
/// else the port's, which its bridge keeps (`BRIDGE_FLAGS_MASTER`, the
/// kernel's default).
fn vlan_message(
    index: u32,
    infos: impl Iterator<Item = (u16, u16)>,
    own: bool,
) -> Result<LinkMessage, Overlong> {
    let mut writer = Writer::new();
    writer.nest(link_attribute::FAMILY_SPECIFIC, |specific| {
        if own {
            specific.put(bridge_specific::FLAGS, &bridge_specific::SELF.to_ne_bytes());
        }
        for (vid, flags) in infos {
            let mut information = flags.to_ne_bytes().to_vec();
            information.extend_from_slice(&vid.to_ne_bytes());
            specific.put(bridge_specific::VLAN_INFORMATION, &information);
        }
    });
    Ok(LinkMessage {
        family: family::BRIDGE,
        index,
        attributes: writer.bytes()?.into_vec(),
        ..LinkMessage::default()
    })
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
                OperationalState::Up => true,
                OperationalState::Unknown => !self.kind.states_its_operation(),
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
                OperationalState::Unknown
                    | OperationalState::Down
                    | OperationalState::LowerLayerDown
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
        Self::of_bytes(name.as_bytes())
    }

    /// The congestion control whose name is `bytes`, as [`Self::named`]
    /// takes a name.
    fn of_bytes(bytes: &[u8]) -> Option<Self> {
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
fn ip_family(number: u8) -> Option<Family> {
    match number {
        family::INET => Some(Family::Ipv4),
        family::INET6 => Some(Family::Ipv6),
        _ => None,
    }
}

/// The router a route's `RTA_VIA` names (`struct rtvia`: its family in
/// two bytes of the machine's order, then its address), where it is of an
/// IP family; none where it is of another, a link layer's.
///
/// # Errors
///
/// [`Malformed`]: fewer than two bytes, or an address of an IP family
/// whose length is not its family's.
fn via(value: &[u8]) -> Result<Option<IpAddr>, Malformed> {
    let Some((number, address)) = value.split_first_chunk::<2>() else {
        return Err(Malformed);
    };
    match u8::try_from(u16::from_ne_bytes(*number)) {
        Ok(number @ (family::INET | family::INET6)) => ip_address(number, address).map(Some),
        _ => Ok(None),
    }
}

/// A link's operational state (`IFLA_OPERSTATE`, `IF_OPER_*` of
/// `linux/if.h`; RFC 2863's `ifOperStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationalState {
    /// `IF_OPER_UNKNOWN`: none set.
    Unknown,
    /// `IF_OPER_NOTPRESENT`: a component of it missing.
    NotPresent,
    /// `IF_OPER_DOWN`.
    Down,
    /// `IF_OPER_LOWERLAYERDOWN`: down for a link it is on.
    LowerLayerDown,
    /// `IF_OPER_TESTING`: under test.
    Testing,
    /// `IF_OPER_DORMANT`: waiting for an event, an authentication.
    Dormant,
    /// `IF_OPER_UP`.
    Up,
    /// A state a later kernel may add, by its number.
    Other(u8),
}

impl From<u8> for OperationalState {
    fn from(number: u8) -> Self {
        match number {
            0 => Self::Unknown,
            1 => Self::NotPresent,
            2 => Self::Down,
            3 => Self::LowerLayerDown,
            4 => Self::Testing,
            5 => Self::Dormant,
            6 => Self::Up,
            other => Self::Other(other),
        }
    }
}

impl From<OperationalState> for u8 {
    fn from(state: OperationalState) -> Self {
        match state {
            OperationalState::Unknown => 0,
            OperationalState::NotPresent => 1,
            OperationalState::Down => 2,
            OperationalState::LowerLayerDown => 3,
            OperationalState::Testing => 4,
            OperationalState::Dormant => 5,
            OperationalState::Up => 6,
            OperationalState::Other(other) => other,
        }
    }
}

/// A neighbour's state (`ndm_state`, `NUD_*` of `linux/neighbour.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NeighbourState {
    /// `NUD_NONE`: no state.
    None,
    /// `NUD_INCOMPLETE`: being resolved.
    Incomplete,
    /// `NUD_REACHABLE`: confirmed lately.
    Reachable,
    /// `NUD_STALE`: not confirmed lately.
    Stale,
    /// `NUD_DELAY`: waiting before it is probed.
    Delay,
    /// `NUD_PROBE`: being probed.
    Probe,
    /// `NUD_FAILED`: not resolved.
    Failed,
    /// `NUD_NOARP`: needs no resolution.
    NoArp,
    /// `NUD_PERMANENT`: set by hand.
    Permanent,
    /// Several bits, or one a later kernel may add, by its number.
    Other(u16),
}

impl From<u16> for NeighbourState {
    fn from(number: u16) -> Self {
        match number {
            0 => Self::None,
            0x01 => Self::Incomplete,
            0x02 => Self::Reachable,
            0x04 => Self::Stale,
            0x08 => Self::Delay,
            0x10 => Self::Probe,
            0x20 => Self::Failed,
            0x40 => Self::NoArp,
            0x80 => Self::Permanent,
            other => Self::Other(other),
        }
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
/// the link's kind, which a link's own message says. A message whose
/// attributes cannot be read says none; one read from the kernel was
/// refused already ([`RouteNetlinkMessage`]'s reading).
#[must_use]
pub fn link(message: &LinkMessage) -> Option<KernelLink> {
    if message.family == family::BRIDGE {
        return None;
    }
    read_link(message).ok().flatten()
}

/// [`link`]'s reading of any family's message, or why the message is none.
pub(crate) fn read_link(message: &LinkMessage) -> Result<Option<KernelLink>, Malformed> {
    let mut name = None;
    let mut master = None;
    let mut parent = None;
    let mut kind = KernelKind::Device;
    let mut inet = None;
    let mut state = OperationalState::Unknown;
    let (mut port, mut bond_address) = (None, None);
    let (mut address, mut permanent_address) = (None, None);
    let mut xdp = None;
    for attribute in attributes::read(&message.attributes)? {
        match attribute.kind {
            link_attribute::NAME => name = Some(attribute.string()?),
            link_attribute::XDP => xdp = attached(attribute.value)?.or(xdp),
            link_attribute::OPERATIONAL_STATE => state = attribute.u8()?.into(),
            link_attribute::MASTER => master = Some(attribute.u32()?),
            link_attribute::LINK => parent = Some(attribute.u32()?),
            link_attribute::ADDRESS => address = Some(hardware_address(attribute.value)?),
            link_attribute::PERMANENT_ADDRESS => {
                permanent_address = Some(hardware_address(attribute.value)?);
            }
            link_attribute::INFORMATION => {
                Information {
                    kind,
                    port,
                    bond_address,
                } = information(attribute.value)?;
            }
            // The bridge family says its own there ([`port_vlans`]).
            link_attribute::FAMILY_SPECIFIC if message.family != family::BRIDGE => {
                inet = configuration(attribute.value)?.or(inet);
            }
            _ => {}
        }
    }
    if message.flags & link_flags::LOOPBACK != 0 {
        kind = KernelKind::Loopback;
    }
    let Some(name) = name else {
        return Ok(None);
    };
    Ok(Some(KernelLink {
        index: message.index,
        name,
        hardware: address
            .as_deref()
            .and_then(|octets| <[u8; 6]>::try_from(octets).ok()),
        kind,
        master: master.filter(|index| *index != 0),
        parent: parent.filter(|index| *index != 0 && *index != message.index),
        up: message.flags & link_flags::UP != 0,
        carrier: message.flags & link_flags::LOWER_UP != 0,
        state,
        multicast: message.flags & link_flags::MULTICAST != 0
            && message.flags & link_flags::LOOPBACK == 0,
        medium: if message.flags & link_flags::POINT_TO_POINT != 0 {
            Medium::PointToPoint
        } else {
            Medium::Shared
        },
        inet,
        port,
        address,
        permanent_address,
        bond_address,
        framing: Framing::of(message.link_type),
        xdp,
    }))
}

/// The id of the program an `IFLA_XDP` says runs natively, or else
/// generically ([`KernelLink::xdp`]): the first of each mode's ids, as
/// the kernel writes one. An id of another size than four bytes refuses
/// the link.
fn attached(value: &[u8]) -> Result<Option<u32>, Malformed> {
    let (mut native, mut generic) = (None, None);
    for said in attributes::read(value)? {
        match said.kind {
            xdp::NATIVE_PROGRAM => native = native.or(Some(said.u32()?)),
            xdp::GENERIC_PROGRAM => generic = generic.or(Some(said.u32()?)),
            _ => {}
        }
    }
    Ok(native.or(generic))
}

/// What a link's `IFLA_LINKINFO` says of it ([`information`]).
struct Information {
    /// Its kind.
    kind: KernelKind,
    /// Its flags as a bridge's port.
    port: Option<BridgePort>,
    /// The address a bond holds it by.
    bond_address: Option<Vec<u8>>,
}

/// A link's kind, its flags as a bridge's port and the address a bond
/// holds it by, from its `IFLA_LINKINFO`: the port's data read by its
/// master's kind (`IFLA_INFO_SLAVE_KIND`), a bridge's or a bond's, and
/// refused where it does not hold together, whichever reader asks.
fn information(value: &[u8]) -> Result<Information, Malformed> {
    let mut kind = None;
    let mut data = None;
    let mut port_kind = None;
    let mut port_data = None;
    for attribute in attributes::read(value)? {
        match attribute.kind {
            link_information::KIND => kind = Some(attribute.string()?),
            link_information::DATA => data = Some(attribute.value),
            link_information::PORT_KIND => port_kind = Some(attribute.string()?),
            link_information::PORT_DATA => port_data = Some(attribute.value),
            _ => {}
        }
    }
    let (port, bond_address) = match port_kind.as_deref() {
        Some("bridge") => (
            Some(port_data.map_or(Ok(BridgePort::default()), BridgePort::read)?),
            None,
        ),
        Some("bond") => (None, port_data.map(bond_held).transpose()?.flatten()),
        _ => (None, None),
    };
    Ok(Information {
        kind: kind_of(kind.as_deref(), data)?,
        port,
        bond_address,
    })
}

/// The address a bond holds its port by, from the port's data, `data`
/// (`IFLA_INFO_SLAVE_DATA` of a bond's port).
fn bond_held(data: &[u8]) -> Result<Option<Vec<u8>>, Malformed> {
    let mut held = None;
    for attribute in attributes::read(data)? {
        if attribute.kind == bond_port::PERMANENT_ADDRESS {
            held = Some(hardware_address(attribute.value)?);
        }
    }
    Ok(held)
}

/// A link's IPv4 configuration (`IFLA_INET_CONF`, in its `IFLA_AF_SPEC`
/// under `AF_INET`), the settings atomos writes per link of it, where the
/// link has one: the configuration is an array of four-byte values, the
/// first `IPV4_DEVCONF_FORWARDING`'s, each setting's at its number less
/// one. An array too short to hold every setting is refused, never read as
/// fewer.
fn configuration(specific: &[u8]) -> Result<Option<InetConfiguration>, Malformed> {
    let mut configuration = None;
    for by_family in attributes::read(specific)? {
        if by_family.kind != u16::from(family::INET) {
            continue;
        }
        for attribute in attributes::read(by_family.value)? {
            if attribute.kind != inet::CONFIGURATION {
                continue;
            }
            let mut read = InetConfiguration::new();
            for setting in InetSetting::ALL {
                let at = usize::from(setting.number() - 1) * 4;
                let value = attribute.value.get(at..at + 4).ok_or(Malformed)?;
                read.insert(setting, attributes::u32_of(value)?);
            }
            configuration = Some(read);
        }
    }
    Ok(configuration)
}

/// The first attribute of `kind` in `data`, where there is one.
fn first(data: Option<&[u8]>, kind: u16) -> Result<Option<&[u8]>, Malformed> {
    let Some(data) = data else {
        return Ok(None);
    };
    Ok(attributes::read(data)?
        .into_iter()
        .find(|attribute| attribute.kind == kind)
        .map(|attribute| attribute.value))
}

/// A link's kind, from its `IFLA_INFO_KIND` and `IFLA_INFO_DATA`.
fn kind_of(kind: Option<&str>, data: Option<&[u8]>) -> Result<KernelKind, Malformed> {
    Ok(match kind {
        None => KernelKind::Device,
        Some("bond") => KernelKind::Bond {
            mode: first(data, bond::MODE)?
                .map(attributes::u8_of)
                .transpose()?
                .and_then(bond_mode),
        },
        Some("vlan") => KernelKind::Vlan {
            id: first(data, vlan::ID)?
                .map(attributes::u16_of)
                .transpose()?
                .unwrap_or_default(),
        },
        Some("bridge") => KernelKind::Bridge {
            vlan_filtering: first(data, bridge::VLAN_FILTERING)?
                .map(attributes::u8_of)
                .transpose()?
                .map(|on| on != 0),
            link_local_learning: first(data, bridge::BOOLEAN_OPTIONS)?
                .map(link_local_learning)
                .transpose()?
                .flatten(),
        },
        Some("dummy") => KernelKind::Dummy,
        Some("macvlan") => KernelKind::Macvlan {
            mode: first(data, macvlan::MODE)?
                .map(attributes::u32_of)
                .transpose()?
                .and_then(macvlan_mode),
        },
        Some("wireguard") => KernelKind::Wireguard,
        Some("veth") => KernelKind::Veth,
        Some(other) => KernelKind::Other(other.to_owned()),
    })
}

/// Whether a bridge learns the source of a link-local frame, from its
/// `IFLA_BR_MULTI_BOOLOPT` (`struct br_boolopt_multi`: the options' values,
/// then the mask of those said): none where the mask leaves
/// `BR_BOOLOPT_NO_LL_LEARN` unsaid. Bytes of another size than the
/// structure's eight are refused.
fn link_local_learning(options: &[u8]) -> Result<Option<bool>, Malformed> {
    let [v0, v1, v2, v3, m0, m1, m2, m3] = *<&[u8; 8]>::try_from(options).map_err(|_| Malformed)?;
    let value = u32::from_ne_bytes([v0, v1, v2, v3]);
    let mask = u32::from_ne_bytes([m0, m1, m2, m3]);
    let learning = bridge::NO_LINK_LOCAL_LEARNING;
    Ok((mask & learning != 0).then_some(value & learning == 0))
}

/// A bond's mode, in the plan's words: none for one the plan has no word
/// for.
fn bond_mode(mode: u8) -> Option<BondMode> {
    match mode {
        bond::LACP => Some(BondMode::Lacp),
        bond::ACTIVE_BACKUP => Some(BondMode::ActiveBackup),
        bond::ROUND_ROBIN => Some(BondMode::BalanceRr),
        bond::XOR => Some(BondMode::BalanceXor),
        bond::TRANSMIT_BALANCE => Some(BondMode::BalanceTlb),
        bond::ADAPTIVE_BALANCE => Some(BondMode::BalanceAlb),
        _ => None,
    }
}

/// A macvlan link's mode, in the plan's words: none for one the plan has
/// no word for.
fn macvlan_mode(mode: u32) -> Option<MacvlanMode> {
    match mode {
        macvlan::PRIVATE => Some(MacvlanMode::Private),
        macvlan::VEPA => Some(MacvlanMode::Vepa),
        macvlan::BRIDGE => Some(MacvlanMode::Bridge),
        macvlan::PASSTHRU => Some(MacvlanMode::Passthru),
        _ => None,
    }
}

/// An address of either family: none of another family, or that says no
/// address.
#[must_use]
pub fn address(message: &AddressMessage) -> Option<KernelAddress> {
    read_address(message).ok().flatten()
}

/// [`address`], or why the message is none.
pub(crate) fn read_address(message: &AddressMessage) -> Result<Option<KernelAddress>, Malformed> {
    if ip_family(message.family).is_none() {
        return Ok(None);
    }
    let mut address = None;
    let mut local = None;
    let mut protocol = 0;
    // The header's eight bits of flags, which `IFA_FLAGS` says whole where
    // the kernel sends it.
    let mut failed = u32::from(message.flags) & address_attribute::DAD_FAILED != 0;
    for attribute in attributes::read(&message.attributes)? {
        match attribute.kind {
            address_attribute::ADDRESS => {
                address = Some(ip_address(message.family, attribute.value)?);
            }
            address_attribute::LOCAL => local = Some(ip_address(message.family, attribute.value)?),
            address_attribute::PROTOCOL => protocol = attribute.u8()?,
            address_attribute::FLAGS => {
                failed = attribute.u32()? & address_attribute::DAD_FAILED != 0;
            }
            _ => {}
        }
    }
    // `IFA_LOCAL` is the machine's own end where the link has another
    // (`IFA_ADDRESS` the peer's); IPv6 says `IFA_ADDRESS` alone.
    let Some(own) = local.or(address) else {
        return Ok(None);
    };
    Ok(Prefix::new(own, message.prefix_length)
        .ok()
        .map(|local| KernelAddress {
            link: message.index,
            local,
            protocol,
            failed,
            // An address's scope (`ifa_scope`) is said in the numbers of a
            // route's (`RT_SCOPE_*`, rtnetlink(7)).
            global: message.scope == route_attribute::SCOPE_UNIVERSE,
        }))
}

/// A route of either family, of every type: the kernel's local and
/// broadcast routes, a blackhole, hold their key as a unicast route does,
/// and one under an intended route's key is a conflict, not a refusal.
#[must_use]
pub fn route(message: &RouteMessage) -> Option<KernelRoute> {
    read_route(message).ok().flatten()
}

/// [`route`], or why the message is none.
pub(crate) fn read_route(message: &RouteMessage) -> Result<Option<KernelRoute>, Malformed> {
    let Some(family) = ip_family(message.family) else {
        return Ok(None);
    };
    let mut destination = None;
    let mut gateway = None;
    let mut link = None;
    let mut metric = 0;
    let mut table = u32::from(message.table);
    let mut congestion = None;
    for attribute in attributes::read(&message.attributes)? {
        match attribute.kind {
            route_attribute::METRICS => {
                congestion = congestion_named(attribute.value)?;
            }
            route_attribute::DESTINATION => {
                destination = Some(ip_address(message.family, attribute.value)?);
            }
            route_attribute::GATEWAY => {
                gateway = Some(ip_address(message.family, attribute.value)?);
            }
            // A router of the other family (`RTA_VIA`, RFC 5549's IPv4
            // through an IPv6 neighbour): a router all the same; one of no
            // IP family, a link layer's, is none.
            route_attribute::VIA => gateway = via(attribute.value)?,
            route_attribute::OUTPUT_LINK => link = Some(attribute.u32()?),
            route_attribute::PRIORITY => metric = attribute.u32()?,
            route_attribute::TABLE => table = attribute.u32()?,
            _ => {}
        }
    }
    // A default route says no destination: every address of the family.
    let destination = match destination {
        Some(address) => match Prefix::new(address, message.destination_length) {
            Ok(prefix) => prefix,
            Err(_) => return Ok(None),
        },
        None => Prefix::every(family),
    };
    Ok(Some(KernelRoute {
        table,
        destination,
        gateway,
        link,
        metric,
        protocol: message.protocol,
        kind: message.kind,
        congestion,
    }))
}

/// The congestion control a route's metrics (`RTA_METRICS`) name: none
/// where they name none, or a name no kernel registers -- an empty one, or
/// one longer than [`LONGEST_CONGESTION_NAME`] bytes --, the route read
/// still. The name ends at its first zero, as the kernel writes it.
fn congestion_named(metrics: &[u8]) -> Result<Option<Congestion>, Malformed> {
    let mut named = None;
    for metric in attributes::read(metrics)? {
        if metric.kind == route_attribute::CONGESTION_CONTROL {
            let name = metric
                .value
                .split(|byte| *byte == 0)
                .next()
                .unwrap_or_default();
            named = Congestion::of_bytes(name);
        }
    }
    Ok(named)
}

/// `route` written as the kernel is asked to make it, and announces it
/// made -- the one writer of what [`route`] reads: of its type and its
/// maker's protocol, through its router, or on its link alone where it has
/// none, naming its congestion control where it names one. A table past
/// the header's byte is said by its attribute alone.
///
/// # Errors
///
/// [`Overlong`], which no route's attributes are: their lengths are fixed
/// but a congestion control's name, of 15 bytes at most.
pub fn route_message(route: &KernelRoute) -> Result<RouteMessage, Overlong> {
    let mut writer = Writer::new();
    if route.destination.length() > 0 {
        writer.address(route_attribute::DESTINATION, route.destination.address());
    }
    // A router of the route's own family by `RTA_GATEWAY`, one of the
    // other by `RTA_VIA`, as the kernel says each.
    match route.gateway {
        Some(gateway) if Family::of(gateway) == route.destination.family() => {
            writer.address(route_attribute::GATEWAY, gateway);
        }
        Some(gateway) => {
            let (number, octets) = match gateway {
                IpAddr::V4(address) => (family::INET, address.octets().to_vec()),
                IpAddr::V6(address) => (family::INET6, address.octets().to_vec()),
            };
            let mut value = u16::from(number).to_ne_bytes().to_vec();
            value.extend(octets);
            writer.put(route_attribute::VIA, &value);
        }
        None => {}
    }
    if let Some(link) = route.link {
        writer.u32(route_attribute::OUTPUT_LINK, link);
    }
    writer
        .u32(route_attribute::PRIORITY, route.metric)
        .u32(route_attribute::TABLE, route.table);
    // The congestion control by its name, which the kernel looks up -- and
    // loads, where it is a module, for a writer that holds `CAP_NET_ADMIN`
    // in the machine's first user namespace -- and refuses, with the route
    // whole, where it has none of the name: its bytes as they are, ended by
    // a zero.
    if let Some(congestion) = route.congestion {
        let mut name = congestion.bytes().to_vec();
        name.push(0);
        writer.nest(route_attribute::METRICS, |metrics| {
            metrics.put(route_attribute::CONGESTION_CONTROL, &name);
        });
    }
    Ok(RouteMessage {
        family: address_family(route.destination.family()),
        destination_length: route.destination.length(),
        table: header_table(route.table),
        protocol: route.protocol,
        scope: if route.gateway.is_some() {
            route_attribute::SCOPE_UNIVERSE
        } else {
            route_attribute::SCOPE_LINK
        },
        kind: route.kind,
        attributes: writer.bytes()?.into_vec(),
        ..RouteMessage::default()
    })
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
///
/// # Errors
///
/// [`Overlong`], which no question's attributes are: their lengths are
/// fixed.
pub fn lookup_message(lookup: &Lookup) -> Result<RouteMessage, Overlong> {
    let mut writer = Writer::new();
    writer.address(route_attribute::DESTINATION, lookup.destination);
    let mut source_length = 0;
    if let Some((link, source)) = lookup.arriving {
        source_length = Prefix::host(source).length();
        writer
            .u32(route_attribute::INPUT_LINK, link)
            .address(route_attribute::SOURCE, source);
    }
    if let Some(mark) = lookup.mark {
        writer.u32(route_attribute::MARK, mark);
    }
    Ok(RouteMessage {
        family: address_family(Family::of(lookup.destination)),
        destination_length: Prefix::host(lookup.destination).length(),
        source_length,
        flags: route_attribute::FIB_MATCH | route_attribute::LOOKUP_TABLE,
        attributes: writer.bytes()?.into_vec(),
        ..RouteMessage::default()
    })
}

/// `rule` written as the kernel is asked to make it -- the one writer of
/// what [`rule`] reads as [`ObservedRule::Marked`]: a rule that asks its
/// table, by its whole mark where it has one, of its maker's protocol.
///
/// # Errors
///
/// [`Overlong`], which no rule's attributes are: their lengths are fixed.
pub fn rule_message(rule: &KernelRule) -> Result<RuleMessage, Overlong> {
    let mut writer = Writer::new();
    writer
        .u32(rule_attribute::PRIORITY, rule.priority)
        .u32(rule_attribute::TABLE, rule.table);
    if let Some(mark) = rule.mark {
        writer
            .u32(rule_attribute::FIREWALL_MARK, mark)
            .u32(rule_attribute::FIREWALL_MASK, u32::MAX);
    }
    if let Some(length) = rule.suppress_prefix_length {
        writer.u32(rule_attribute::SUPPRESS_PREFIX_LENGTH, u32::from(length));
    }
    writer.u8(rule_attribute::PROTOCOL, rule.protocol);
    Ok(RuleMessage {
        family: address_family(rule.family),
        table: header_table(rule.table),
        action: rule_attribute::TO_TABLE,
        attributes: writer.bytes()?.into_vec(),
        ..RuleMessage::default()
    })
}

/// The number netlink gives an IP family (`AF_INET`, `AF_INET6`): the
/// inverse of what a message read is mapped by.
#[must_use]
pub fn address_family(family: Family) -> u8 {
    match family {
        Family::Ipv4 => family::INET,
        Family::Ipv6 => family::INET6,
    }
}

/// The table a header holds where the table is larger than a byte: the
/// table then said by its attribute alone (`RT_TABLE_UNSPEC`).
fn header_table(table: u32) -> u8 {
    u8::try_from(table).unwrap_or(0)
}

/// A routing rule of either IP family, every one: read with its selectors
/// where it asks a table by its whole mark at most, not inverted
/// ([`ObservedRule::Marked`]); said to select by more where it says any
/// attribute but its priority, maker, table, whole mark and mask, the
/// longest prefix it passes over and a layer-3 master it does not ask --
/// an address, a link, a port, a protocol, a type of service, a user, a
/// tunnel, a realm, a link's group, a jump, a part of a mark, or an
/// attribute this reader does not know, a selector a newer kernel added
/// (`FRA_DSCP`, `FRA_FLOWLABEL`) and says only where the rule has it, so
/// that a rule read without it would read as one it is not -- or does
/// other than ask a table ([`ObservedRule::Wider`]). None only of a family
/// that is no IP family.
#[must_use]
pub fn rule(message: &RuleMessage) -> Option<ObservedRule> {
    read_rule(message).ok().flatten()
}

/// [`rule`], or why the message is none.
pub(crate) fn read_rule(message: &RuleMessage) -> Result<Option<ObservedRule>, Malformed> {
    let Some(family) = ip_family(message.family) else {
        return Ok(None);
    };
    let mut priority = 0;
    let mut protocol = 0;
    let mut table = u32::from(message.table);
    let mut mark = None;
    let mut masked = false;
    let mut suppress_prefix_length = None;
    let mut selects_more = message.action != rule_attribute::TO_TABLE
        || message.flags & rule_attribute::INVERT != 0
        || message.source_length != 0
        || message.destination_length != 0
        || message.type_of_service != 0;
    for attribute in attributes::read(&message.attributes)? {
        match attribute.kind {
            rule_attribute::PRIORITY => priority = attribute.u32()?,
            rule_attribute::PROTOCOL => protocol = attribute.u8()?,
            rule_attribute::TABLE => table = attribute.u32()?,
            rule_attribute::FIREWALL_MARK => mark = Some(attribute.u32()?),
            // The kernel says the mask of every rule that selects by a
            // mark, and the mark only where it is not nought
            // (`fib_nl_fill_rule`): a whole mask alone selects mark 0.
            rule_attribute::FIREWALL_MASK => {
                masked = true;
                selects_more |= attribute.u32()? != u32::MAX;
            }
            // The kernel says -1, every bit set, for a rule that passes
            // over nothing.
            rule_attribute::SUPPRESS_PREFIX_LENGTH => {
                suppress_prefix_length = u8::try_from(attribute.u32()?).ok();
            }
            rule_attribute::LAYER_3_MASTER => selects_more |= attribute.u8()? != 0,
            _ => selects_more = true,
        }
    }
    if selects_more {
        return Ok(Some(ObservedRule::Wider(WiderRule {
            family,
            priority,
            protocol,
        })));
    }
    Ok(Some(ObservedRule::Marked(KernelRule {
        family,
        priority,
        table,
        mark: mark.or(masked.then_some(0)),
        suppress_prefix_length,
        protocol,
    })))
}

/// A neighbour of either IP family: none of another family -- a bridge's
/// forwarding entry -- or that says no IP address.
#[must_use]
pub fn neighbour(message: &NeighbourMessage) -> Option<KernelNeighbour> {
    read_neighbour(message).ok().flatten()
}

/// [`neighbour`], or why the message is none.
pub(crate) fn read_neighbour(
    message: &NeighbourMessage,
) -> Result<Option<KernelNeighbour>, Malformed> {
    if ip_family(message.family).is_none() {
        return Ok(None);
    }
    let mut address = None;
    let mut link_layer = None;
    for attribute in attributes::read(&message.attributes)? {
        match attribute.kind {
            neighbour_attribute::DESTINATION => {
                address = Some(ip_address(message.family, attribute.value)?);
            }
            neighbour_attribute::LINK_LAYER_ADDRESS => link_layer = Some(attribute.value.to_vec()),
            _ => {}
        }
    }
    Ok(address.map(|address| KernelNeighbour {
        link: message.index,
        address,
        link_layer,
        state: NeighbourState::from(message.state),
    }))
}

#[cfg(test)]
mod tests;

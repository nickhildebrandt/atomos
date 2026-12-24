// SPDX-License-Identifier: Apache-2.0

//! The route family's messages (rtnetlink(7)), as the kernel frames them:
//! each kind's fixed header -- `struct ifinfomsg`, `ifaddrmsg`, `rtmsg`,
//! `fib_rule_hdr` and `ndmsg` of `linux/rtnetlink.h`, `linux/if_link.h`
//! and `linux/fib_rules.h` -- and its attributes, kept as the kernel wrote
//! them. An attribute no reader of atomos knows is kept, never an error;
//! the ones the readers of [`super`] take are read whole or refuse the
//! message ([`super::read_link`] and its siblings, run on every message
//! read).
//!
//! Every number here is the kernel's, held to its headers by the tests
//! (`linux-raw-sys`, `libc`, where they have the number) and to the kernel
//! itself (`tests/kernel.rs`, and `ip -json` beside it).

use std::net::IpAddr;

use crate::attributes::{self, Malformed};
use crate::{Announcement, Buffer, Payload, Readable, family};

/// `RTM_*`: the types of the route family's messages atomos reads and
/// writes.
const NEW_LINK: u16 = 16;
const DELETE_LINK: u16 = 17;
const GET_LINK: u16 = 18;
const SET_LINK: u16 = 19;
const NEW_ADDRESS: u16 = 20;
const DELETE_ADDRESS: u16 = 21;
const GET_ADDRESS: u16 = 22;
const NEW_ROUTE: u16 = 24;
const DELETE_ROUTE: u16 = 25;
const GET_ROUTE: u16 = 26;
const NEW_NEIGHBOUR: u16 = 28;
const DELETE_NEIGHBOUR: u16 = 29;
const GET_NEIGHBOUR: u16 = 30;
const NEW_RULE: u16 = 32;
const DELETE_RULE: u16 = 33;
const GET_RULE: u16 = 34;

/// The sizes of the kinds' fixed headers.
const LINK_HEADER: usize = 16;
const ADDRESS_HEADER: usize = 8;
const ROUTE_HEADER: usize = 12;
const RULE_HEADER: usize = 12;
const NEIGHBOUR_HEADER: usize = 12;

/// A link's flags (`IFF_*`, `linux/if.h`) atomos reads and sets.
pub mod link_flags {
    /// Administratively up (`IFF_UP`).
    pub const UP: u32 = 0x1;
    /// The loopback (`IFF_LOOPBACK`).
    pub const LOOPBACK: u32 = 0x8;
    /// A link of two ends (`IFF_POINTOPOINT`).
    pub const POINT_TO_POINT: u32 = 0x10;
    /// Carries multicast (`IFF_MULTICAST`).
    pub const MULTICAST: u32 = 0x1000;
    /// Its carrier on, the driver's word (`IFF_LOWER_UP`).
    pub const LOWER_UP: u32 = 0x1_0000;
}

/// A link's attributes (`IFLA_*`, `linux/if_link.h`) atomos reads and
/// writes.
pub mod link_attribute {
    /// Its link-layer address (`IFLA_ADDRESS`).
    pub const ADDRESS: u16 = 1;
    /// Its name (`IFLA_IFNAME`).
    pub const NAME: u16 = 3;
    /// Its largest frame (`IFLA_MTU`).
    pub const MTU: u16 = 4;
    /// The link it is on (`IFLA_LINK`).
    pub const LINK: u16 = 5;
    /// The bond or bridge it is a member of (`IFLA_MASTER`).
    pub const MASTER: u16 = 10;
    /// Its operational state (`IFLA_OPERSTATE`).
    pub const OPERATIONAL_STATE: u16 = 16;
    /// What it is, nested (`IFLA_LINKINFO`): [`super::link_information`].
    pub const INFORMATION: u16 = 18;
    /// What each address family says of it, nested by family
    /// (`IFLA_AF_SPEC`); of the bridge family, [`super::bridge_specific`].
    pub const FAMILY_SPECIFIC: u16 = 26;
    /// What a dump is to say beside the link (`IFLA_EXT_MASK`).
    pub const EXTENSION_MASK: u16 = 29;
    /// The XDP programs it runs, nested (`IFLA_XDP`): [`super::xdp`].
    pub const XDP: u16 = 43;
    /// The address its hardware was made with (`IFLA_PERM_ADDRESS`).
    pub const PERMANENT_ADDRESS: u16 = 54;
}

/// A link's link-layer types (`ifi_type`, `ARPHRD_*` of
/// `linux/if_arp.h`) atomos tells apart.
pub mod link_type {
    /// Ethernet's (`ARPHRD_ETHER`).
    pub const ETHERNET: u16 = 1;
    /// A PPP session's (`ARPHRD_PPP`).
    pub const PPP: u16 = 512;
}

/// The XDP programs a link runs (`IFLA_XDP_*`), nested in
/// [`link_attribute::XDP`]: each mode's by its id, as `rtnl_xdp_fill`
/// writes them.
pub mod xdp {
    /// The id of the program its driver runs, natively
    /// (`IFLA_XDP_DRV_PROG_ID`).
    pub const NATIVE_PROGRAM: u16 = 5;
    /// The id of the program the kernel runs generically, on its socket
    /// buffers (`IFLA_XDP_SKB_PROG_ID`).
    pub const GENERIC_PROGRAM: u16 = 6;
}

/// What a link is (`IFLA_INFO_*`), nested in
/// [`link_attribute::INFORMATION`].
pub mod link_information {
    /// Its kind's word (`IFLA_INFO_KIND`): `bond`, `vlan`, `bridge`.
    pub const KIND: u16 = 1;
    /// Its kind's data, nested (`IFLA_INFO_DATA`).
    pub const DATA: u16 = 2;
    /// The kind of its master, where it is a port (`IFLA_INFO_SLAVE_KIND`).
    pub const PORT_KIND: u16 = 4;
    /// Its data as its master's port, nested (`IFLA_INFO_SLAVE_DATA`).
    pub const PORT_DATA: u16 = 5;
}

/// A bond's data (`IFLA_BOND_*`) and its modes (`BOND_MODE_*`,
/// `linux/if_bonding.h`).
pub mod bond {
    /// Its mode, one byte (`IFLA_BOND_MODE`).
    pub const MODE: u16 = 1;
    /// How often it checks its members' links, in milliseconds
    /// (`IFLA_BOND_MIIMON`).
    pub const LINK_CHECK_INTERVAL: u16 = 3;
    /// How often LACP's partner is asked to send (`IFLA_BOND_AD_LACP_RATE`).
    pub const LACP_RATE: u16 = 21;
    /// LACP's fast rate: every second.
    pub const LACP_FAST: u8 = 1;
    /// `BOND_MODE_ROUNDROBIN`.
    pub const ROUND_ROBIN: u8 = 0;
    /// `BOND_MODE_ACTIVEBACKUP`.
    pub const ACTIVE_BACKUP: u8 = 1;
    /// `BOND_MODE_XOR`.
    pub const XOR: u8 = 2;
    /// `BOND_MODE_BROADCAST`.
    pub const BROADCAST: u8 = 3;
    /// `BOND_MODE_8023AD`: IEEE 802.3ad, LACP.
    pub const LACP: u8 = 4;
    /// `BOND_MODE_TLB`.
    pub const TRANSMIT_BALANCE: u8 = 5;
    /// `BOND_MODE_ALB`.
    pub const ADAPTIVE_BALANCE: u8 = 6;
}

/// A bond's member's data (`IFLA_BOND_SLAVE_*`).
pub mod bond_port {
    /// The address its card was made with, which the bond may have changed
    /// (`IFLA_BOND_SLAVE_PERM_HWADDR`).
    pub const PERMANENT_ADDRESS: u16 = 4;
}

/// A VLAN device's data (`IFLA_VLAN_*`, `linux/if_link.h`;
/// `VLAN_FLAG_*`, `linux/if_vlan.h`).
pub mod vlan {
    /// Its id, two bytes (`IFLA_VLAN_ID`).
    pub const ID: u16 = 1;
    /// Its flags and the mask of those set (`IFLA_VLAN_FLAGS`).
    pub const FLAGS: u16 = 2;
    /// Its headers reordered (`VLAN_FLAG_REORDER_HDR`).
    pub const REORDER_HEADER: u32 = 0x1;
}

/// A bridge's data (`IFLA_BR_*`).
pub mod bridge {
    /// Whether its ports filter by VLAN, one byte (`IFLA_BR_VLAN_FILTERING`).
    pub const VLAN_FILTERING: u16 = 7;
    /// The VLAN a port is given as its own as it joins, two bytes; nought
    /// for none (`IFLA_BR_VLAN_DEFAULT_PVID`).
    pub const VLAN_DEFAULT_PVID: u16 = 39;
    /// Its boolean options and the mask of those said, four bytes each
    /// (`IFLA_BR_MULTI_BOOLOPT`, `struct br_boolopt_multi`).
    pub const BOOLEAN_OPTIONS: u16 = 46;
    /// Of [`BOOLEAN_OPTIONS`]: it does not learn the source of a link-local
    /// frame (`BR_BOOLOPT_NO_LL_LEARN`, `linux/if_bridge.h`, bit 0).
    pub const NO_LINK_LOCAL_LEARNING: u32 = 1;
}

/// A bridge port's data (`IFLA_BRPORT_*`), each flag one byte.
pub mod bridge_port {
    /// `IFLA_BRPORT_FAST_LEAVE`.
    pub const FAST_LEAVE: u16 = 7;
    /// `IFLA_BRPORT_LEARNING`.
    pub const LEARNING: u16 = 8;
    /// `IFLA_BRPORT_UNICAST_FLOOD`.
    pub const UNICAST_FLOOD: u16 = 9;
    /// `IFLA_BRPORT_MCAST_FLOOD`.
    pub const MULTICAST_FLOOD: u16 = 27;
    /// `IFLA_BRPORT_BCAST_FLOOD`.
    pub const BROADCAST_FLOOD: u16 = 30;
    /// `IFLA_BRPORT_NEIGH_SUPPRESS`.
    pub const NEIGHBOUR_SUPPRESSION: u16 = 32;
    /// `IFLA_BRPORT_ISOLATED`.
    pub const ISOLATED: u16 = 33;
    /// `IFLA_BRPORT_LOCKED`.
    pub const LOCKED: u16 = 39;
    /// `IFLA_BRPORT_MAB`.
    pub const MAB: u16 = 40;
    /// The most multicast groups, four bytes (`IFLA_BRPORT_MCAST_MAX_GROUPS`).
    pub const MULTICAST_GROUPS_MOST: u16 = 42;
}

/// A macvlan link's data (`IFLA_MACVLAN_*`) and modes (`MACVLAN_MODE_*`).
pub mod macvlan {
    /// Its mode, four bytes (`IFLA_MACVLAN_MODE`).
    pub const MODE: u16 = 1;
    /// Its flags, two bytes (`IFLA_MACVLAN_FLAGS`).
    pub const FLAGS: u16 = 2;
    /// Of its flags: the link it is on left out of promiscuous mode
    /// (`MACVLAN_FLAG_NOPROMISC`).
    pub const NO_PROMISCUOUS: u16 = 1;
    /// `MACVLAN_MODE_PRIVATE`.
    pub const PRIVATE: u32 = 1;
    /// `MACVLAN_MODE_VEPA`.
    pub const VEPA: u32 = 2;
    /// `MACVLAN_MODE_BRIDGE`.
    pub const BRIDGE: u32 = 4;
    /// `MACVLAN_MODE_PASSTHRU`: it takes the link it is on over.
    pub const PASSTHRU: u32 = 8;
}

/// A VXLAN device's data (`IFLA_VXLAN_*`, `linux/if_link.h`).
pub mod vxlan {
    /// Its network identifier (`IFLA_VXLAN_ID`).
    pub const ID: u16 = 1;
    /// The address its UDP socket is bound to (`IFLA_VXLAN_LOCAL`).
    pub const LOCAL: u16 = 4;
    /// Its UDP port, in network byte order (`IFLA_VXLAN_PORT`).
    pub const PORT: u16 = 15;
}

/// A wire pair's data (`VETH_INFO_*`, `linux/veth.h`).
pub mod veth {
    /// The other end: a link's header and attributes (`VETH_INFO_PEER`).
    pub const PEER: u16 = 1;
}

/// What IPv4 says of a link (`IFLA_INET_*`, `linux/if_link.h`;
/// `IPV4_DEVCONF_*`, `linux/ip.h`), nested in the link's
/// [`link_attribute::FAMILY_SPECIFIC`] under [`family::INET`].
pub mod inet {
    /// Its configuration (`IFLA_INET_CONF`): the kernel says it as an
    /// array of four-byte values, the first `IPV4_DEVCONF_FORWARDING`'s; it
    /// is set as attributes each typed by the value's number.
    pub const CONFIGURATION: u16 = 1;
    /// `IPV4_DEVCONF_PROXY_ARP`.
    pub const PROXY_ARP: u16 = 3;
    /// `IPV4_DEVCONF_ACCEPT_REDIRECTS`.
    pub const ACCEPT_REDIRECTS: u16 = 4;
    /// `IPV4_DEVCONF_SECURE_REDIRECTS`.
    pub const SECURE_REDIRECTS: u16 = 5;
    /// `IPV4_DEVCONF_SEND_REDIRECTS`.
    pub const SEND_REDIRECTS: u16 = 6;
    /// `IPV4_DEVCONF_RP_FILTER`.
    pub const RP_FILTER: u16 = 8;
    /// `IPV4_DEVCONF_PROMOTE_SECONDARIES`.
    pub const PROMOTE_SECONDARIES: u16 = 20;
    /// `IPV4_DEVCONF_PROXY_ARP_PVLAN`.
    pub const PROXY_ARP_PVLAN: u16 = 25;
    /// `IPV4_DEVCONF_IGNORE_ROUTES_WITH_LINKDOWN`.
    pub const IGNORE_ROUTES_WITH_LINKDOWN: u16 = 29;
}

/// What the bridge family says of a link (`IFLA_BRIDGE_*`,
/// `linux/if_bridge.h`), in a link's [`link_attribute::FAMILY_SPECIFIC`] of
/// [`family::BRIDGE`].
pub mod bridge_specific {
    /// To whom a request is (`IFLA_BRIDGE_FLAGS`): the bridge's own,
    /// [`SELF`], or its port's, which its bridge keeps.
    pub const FLAGS: u16 = 0;
    /// One VLAN of the link (`IFLA_BRIDGE_VLAN_INFO`): `struct
    /// bridge_vlan_info`, its flags and its id, two bytes each.
    pub const VLAN_INFORMATION: u16 = 2;
    /// `BRIDGE_FLAGS_SELF`.
    pub const SELF: u16 = 2;
    /// `BRIDGE_VLAN_INFO_PVID`.
    pub const PVID: u16 = 0x2;
    /// `BRIDGE_VLAN_INFO_UNTAGGED`.
    pub const UNTAGGED: u16 = 0x4;
    /// `BRIDGE_VLAN_INFO_RANGE_BEGIN`.
    pub const RANGE_BEGIN: u16 = 0x8;
    /// `BRIDGE_VLAN_INFO_RANGE_END`.
    pub const RANGE_END: u16 = 0x10;
    /// `RTEXT_FILTER_BRVLAN_COMPRESSED`, of [`super::link_attribute::EXTENSION_MASK`].
    pub const VLANS_IN_RANGES: u32 = 0x4;
}

/// An address's attributes (`IFA_*`, `linux/if_addr.h`) and flags
/// (`IFA_F_*`).
pub mod address_attribute {
    /// The address, or the peer's of a point-to-point link (`IFA_ADDRESS`).
    pub const ADDRESS: u16 = 1;
    /// The machine's own end (`IFA_LOCAL`).
    pub const LOCAL: u16 = 2;
    /// The broadcast address (`IFA_BROADCAST`).
    pub const BROADCAST: u16 = 4;
    /// Its flags whole, four bytes (`IFA_FLAGS`).
    pub const FLAGS: u16 = 8;
    /// Who made it (`IFA_PROTO`).
    pub const PROTOCOL: u16 = 11;
    /// No duplicate address detection (`IFA_F_NODAD`).
    pub const NO_DAD: u32 = 0x2;
    /// [`NO_DAD`] as the header's eight bits of flags say it (`IFA_F_NODAD`
    /// in `ifa_flags`).
    pub const HEADER_NO_DAD: u8 = 0x2;
    /// Duplicate address detection failed (`IFA_F_DADFAILED`).
    pub const DAD_FAILED: u32 = 0x8;
}

/// A route's attributes (`RTA_*`), types (`RTN_*`) and scopes
/// (`RT_SCOPE_*`, `linux/rtnetlink.h`).
pub mod route_attribute {
    /// Where to (`RTA_DST`).
    pub const DESTINATION: u16 = 1;
    /// Where from (`RTA_SRC`).
    pub const SOURCE: u16 = 2;
    /// The link a packet arrives on, of a lookup (`RTA_IIF`).
    pub const INPUT_LINK: u16 = 3;
    /// The link it leaves by (`RTA_OIF`).
    pub const OUTPUT_LINK: u16 = 4;
    /// The router it goes through (`RTA_GATEWAY`).
    pub const GATEWAY: u16 = 5;
    /// Its metric (`RTA_PRIORITY`).
    pub const PRIORITY: u16 = 6;
    /// Its metrics, nested (`RTA_METRICS`): each an attribute of its own
    /// (`RTAX_*`).
    pub const METRICS: u16 = 8;
    /// Of its metrics: the name of the TCP congestion control it names,
    /// ended by a zero (`RTAX_CC_ALGO`).
    pub const CONGESTION_CONTROL: u16 = 16;
    /// Its table, four bytes (`RTA_TABLE`).
    pub const TABLE: u16 = 15;
    /// The firewall's mark a packet carries, of a lookup (`RTA_MARK`).
    pub const MARK: u16 = 16;
    /// The router it goes through, of another family than the route's
    /// (`RTA_VIA`, RFC 5549's IPv4 through an IPv6 neighbour): the
    /// router's address family in two bytes of the machine's order
    /// (`struct rtvia`'s `rtvia_family`), then its address.
    pub const VIA: u16 = 18;
    /// Of a lookup's flags (`rtm_flags`): the table the route was found in
    /// said (`RTM_F_LOOKUP_TABLE`).
    pub const LOOKUP_TABLE: u32 = 0x1000;
    /// Of a lookup's flags: answered by the route that matched, whole
    /// (`RTM_F_FIB_MATCH`).
    pub const FIB_MATCH: u32 = 0x2000;
    /// `RTN_UNICAST`: a route that forwards.
    pub const UNICAST: u8 = 1;
    /// `RTN_LOCAL`: a route to an address of the machine's own, by which
    /// what is sent to it is delivered here.
    pub const LOCAL: u8 = 2;
    /// `RTN_BLACKHOLE`: a route that drops what it is asked for.
    pub const BLACKHOLE: u8 = 6;
    /// `RT_SCOPE_UNIVERSE`: reached through a router.
    pub const SCOPE_UNIVERSE: u8 = 0;
    /// `RT_SCOPE_LINK`: reached on the link.
    pub const SCOPE_LINK: u8 = 253;
    /// `RT_SCOPE_NOWHERE`: of any scope, as a deletion asks.
    pub const SCOPE_NOWHERE: u8 = 255;
}

/// A routing rule's attributes (`FRA_*`), actions (`FR_ACT_*`) and flags
/// (`FIB_RULE_*`, `linux/fib_rules.h`).
pub mod rule_attribute {
    /// When it is asked (`FRA_PRIORITY`).
    pub const PRIORITY: u16 = 6;
    /// The mark a packet must carry (`FRA_FWMARK`).
    pub const FIREWALL_MARK: u16 = 10;
    /// The longest prefix it passes over (`FRA_SUPPRESS_PREFIXLEN`).
    pub const SUPPRESS_PREFIX_LENGTH: u16 = 14;
    /// The table it asks, four bytes (`FRA_TABLE`).
    pub const TABLE: u16 = 15;
    /// The bits of the mark it compares (`FRA_FWMASK`).
    pub const FIREWALL_MASK: u16 = 16;
    /// Whether it asks the table of a layer-3 master device, one byte
    /// (`FRA_L3MDEV`).
    pub const LAYER_3_MASTER: u16 = 19;
    /// Who made it (`FRA_PROTOCOL`).
    pub const PROTOCOL: u16 = 21;
    /// `FR_ACT_TO_TBL`: asks a table.
    pub const TO_TABLE: u8 = 1;
    /// `FIB_RULE_INVERT`: selects what does not match.
    pub const INVERT: u32 = 0x2;
}

/// A neighbour's attributes (`NDA_*`, `linux/neighbour.h`).
pub mod neighbour_attribute {
    /// Its IP address (`NDA_DST`).
    pub const DESTINATION: u16 = 1;
    /// Its link-layer address (`NDA_LLADDR`).
    pub const LINK_LAYER_ADDRESS: u16 = 2;
}

/// A link's message (`struct ifinfomsg`, then its attributes).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkMessage {
    /// The family it is said in (`ifi_family`): [`family::UNSPECIFIED`],
    /// or [`family::BRIDGE`] for a bridge's own.
    pub family: u8,
    /// Its link layer's type (`ifi_type`, `ARPHRD_*`).
    pub link_type: u16,
    /// Its index (`ifi_index`), nought for none.
    pub index: u32,
    /// Its flags (`ifi_flags`, [`link_flags`]).
    pub flags: u32,
    /// The flags a request changes (`ifi_change`).
    pub change: u32,
    /// Its attributes, as the kernel frames them ([`link_attribute`]).
    pub attributes: Vec<u8>,
}

/// An address's message (`struct ifaddrmsg`, then its attributes).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AddressMessage {
    /// Its family (`ifa_family`).
    pub family: u8,
    /// Its prefix length (`ifa_prefixlen`).
    pub prefix_length: u8,
    /// The low eight bits of its flags (`ifa_flags`); `IFA_FLAGS` says
    /// them whole.
    pub flags: u8,
    /// Its scope (`ifa_scope`).
    pub scope: u8,
    /// The index of its link (`ifa_index`).
    pub index: u32,
    /// Its attributes ([`address_attribute`]).
    pub attributes: Vec<u8>,
}

/// A route's message (`struct rtmsg`, then its attributes).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RouteMessage {
    /// Its family (`rtm_family`).
    pub family: u8,
    /// The prefix length of where to (`rtm_dst_len`).
    pub destination_length: u8,
    /// The prefix length of where from (`rtm_src_len`).
    pub source_length: u8,
    /// The type of service it selects (`rtm_tos`).
    pub type_of_service: u8,
    /// Its table, where below 256 (`rtm_table`); else `RTA_TABLE` says it.
    pub table: u8,
    /// Who made it (`rtm_protocol`).
    pub protocol: u8,
    /// How far its destination is (`rtm_scope`).
    pub scope: u8,
    /// Its type (`rtm_type`, `RTN_*`).
    pub kind: u8,
    /// Its flags (`rtm_flags`).
    pub flags: u32,
    /// Its attributes ([`route_attribute`]).
    pub attributes: Vec<u8>,
}

/// A routing rule's message (`struct fib_rule_hdr`, then its attributes).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuleMessage {
    /// Its family.
    pub family: u8,
    /// The prefix length of the destination it selects (`dst_len`).
    pub destination_length: u8,
    /// The prefix length of the source it selects (`src_len`).
    pub source_length: u8,
    /// The type of service it selects (`tos`).
    pub type_of_service: u8,
    /// Its table, where below 256; else `FRA_TABLE` says it.
    pub table: u8,
    /// What it does (`action`, `FR_ACT_*`).
    pub action: u8,
    /// Its flags (`flags`, `FIB_RULE_*`).
    pub flags: u32,
    /// Its attributes ([`rule_attribute`]).
    pub attributes: Vec<u8>,
}

/// A neighbour's message (`struct ndmsg`, then its attributes).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NeighbourMessage {
    /// Its family (`ndm_family`).
    pub family: u8,
    /// The index of the link it is reached on (`ndm_ifindex`).
    pub index: u32,
    /// Its state (`ndm_state`, `NUD_*`).
    pub state: u16,
    /// Its flags (`ndm_flags`).
    pub flags: u8,
    /// Its type (`ndm_type`).
    pub kind: u8,
    /// Its attributes ([`neighbour_attribute`]).
    pub attributes: Vec<u8>,
}

/// A message of the route family: what it is about, and what it says or
/// asks of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteNetlinkMessage {
    /// A link, as the kernel has it, or to make (`RTM_NEWLINK`).
    NewLink(LinkMessage),
    /// A link gone, or to take away (`RTM_DELLINK`).
    DeleteLink(LinkMessage),
    /// The links asked (`RTM_GETLINK`).
    GetLink(LinkMessage),
    /// A link to change (`RTM_SETLINK`).
    SetLink(LinkMessage),
    /// An address, as the kernel has it, or to add (`RTM_NEWADDR`).
    NewAddress(AddressMessage),
    /// An address gone, or to take away (`RTM_DELADDR`).
    DeleteAddress(AddressMessage),
    /// The addresses asked (`RTM_GETADDR`).
    GetAddress(AddressMessage),
    /// A route, as the kernel has it, or to add (`RTM_NEWROUTE`).
    NewRoute(RouteMessage),
    /// A route gone, or to take away (`RTM_DELROUTE`).
    DeleteRoute(RouteMessage),
    /// The routes asked (`RTM_GETROUTE`).
    GetRoute(RouteMessage),
    /// A neighbour, as the kernel has it (`RTM_NEWNEIGH`).
    NewNeighbour(NeighbourMessage),
    /// A neighbour gone (`RTM_DELNEIGH`).
    DeleteNeighbour(NeighbourMessage),
    /// The neighbours asked (`RTM_GETNEIGH`).
    GetNeighbour(NeighbourMessage),
    /// A routing rule, as the kernel has it, or to add (`RTM_NEWRULE`).
    NewRule(RuleMessage),
    /// A routing rule gone, or to take away (`RTM_DELRULE`).
    DeleteRule(RuleMessage),
    /// The routing rules asked (`RTM_GETRULE`).
    GetRule(RuleMessage),
}

impl Payload for RouteNetlinkMessage {
    fn message_type(&self) -> u16 {
        match self {
            Self::NewLink(_) => NEW_LINK,
            Self::DeleteLink(_) => DELETE_LINK,
            Self::GetLink(_) => GET_LINK,
            Self::SetLink(_) => SET_LINK,
            Self::NewAddress(_) => NEW_ADDRESS,
            Self::DeleteAddress(_) => DELETE_ADDRESS,
            Self::GetAddress(_) => GET_ADDRESS,
            Self::NewRoute(_) => NEW_ROUTE,
            Self::DeleteRoute(_) => DELETE_ROUTE,
            Self::GetRoute(_) => GET_ROUTE,
            Self::NewNeighbour(_) => NEW_NEIGHBOUR,
            Self::DeleteNeighbour(_) => DELETE_NEIGHBOUR,
            Self::GetNeighbour(_) => GET_NEIGHBOUR,
            Self::NewRule(_) => NEW_RULE,
            Self::DeleteRule(_) => DELETE_RULE,
            Self::GetRule(_) => GET_RULE,
        }
    }

    fn write(&self, bytes: &mut Buffer) {
        match self {
            Self::NewLink(message)
            | Self::DeleteLink(message)
            | Self::GetLink(message)
            | Self::SetLink(message) => message.write(bytes),
            Self::NewAddress(message)
            | Self::DeleteAddress(message)
            | Self::GetAddress(message) => message.write(bytes),
            Self::NewRoute(message) | Self::DeleteRoute(message) | Self::GetRoute(message) => {
                message.write(bytes);
            }
            Self::NewNeighbour(message)
            | Self::DeleteNeighbour(message)
            | Self::GetNeighbour(message) => message.write(bytes),
            Self::NewRule(message) | Self::DeleteRule(message) | Self::GetRule(message) => {
                message.write(bytes);
            }
        }
    }
}

impl Readable for RouteNetlinkMessage {
    /// The message, its header read and its attributes framed, and every
    /// attribute the readers of [`super`] take read: a message they would
    /// read as less than it says is refused here, so that an answer is
    /// read whole or refused (decision 0121).
    fn read(message_type: u16, payload: &[u8]) -> Result<Self, Malformed> {
        let message = match message_type {
            NEW_LINK | DELETE_LINK | GET_LINK | SET_LINK => {
                let link = LinkMessage::read(payload)?;
                super::read_link(&link)?;
                super::port_vlans(&link)?;
                match message_type {
                    NEW_LINK => Self::NewLink(link),
                    DELETE_LINK => Self::DeleteLink(link),
                    GET_LINK => Self::GetLink(link),
                    _ => Self::SetLink(link),
                }
            }
            NEW_ADDRESS | DELETE_ADDRESS | GET_ADDRESS => {
                let address = AddressMessage::read(payload)?;
                super::read_address(&address)?;
                match message_type {
                    NEW_ADDRESS => Self::NewAddress(address),
                    DELETE_ADDRESS => Self::DeleteAddress(address),
                    _ => Self::GetAddress(address),
                }
            }
            NEW_ROUTE | DELETE_ROUTE | GET_ROUTE => {
                let route = RouteMessage::read(payload)?;
                super::read_route(&route)?;
                match message_type {
                    NEW_ROUTE => Self::NewRoute(route),
                    DELETE_ROUTE => Self::DeleteRoute(route),
                    _ => Self::GetRoute(route),
                }
            }
            NEW_NEIGHBOUR | DELETE_NEIGHBOUR | GET_NEIGHBOUR => {
                let neighbour = NeighbourMessage::read(payload)?;
                super::read_neighbour(&neighbour)?;
                match message_type {
                    NEW_NEIGHBOUR => Self::NewNeighbour(neighbour),
                    DELETE_NEIGHBOUR => Self::DeleteNeighbour(neighbour),
                    _ => Self::GetNeighbour(neighbour),
                }
            }
            NEW_RULE | DELETE_RULE | GET_RULE => {
                let rule = RuleMessage::read(payload)?;
                super::read_rule(&rule)?;
                match message_type {
                    NEW_RULE => Self::NewRule(rule),
                    DELETE_RULE => Self::DeleteRule(rule),
                    _ => Self::GetRule(rule),
                }
            }
            _ => return Err(Malformed),
        };
        Ok(message)
    }
}

impl Announcement for RouteNetlinkMessage {
    /// Every one: the groups atomos hears of the route family -- links,
    /// addresses, routes, rules -- announce no kind its reader does not
    /// read.
    fn reads(_: u16, _: &[u8]) -> bool {
        true
    }
}

/// The header of `payload`, `size` bytes, and its attributes, framed.
fn split(payload: &[u8], size: usize) -> Result<(&[u8], Vec<u8>), Malformed> {
    let (header, attributes) = payload.split_at_checked(size).ok_or(Malformed)?;
    attributes::read(attributes)?;
    Ok((header, attributes.to_vec()))
}

/// The `N` bytes at `at` of `header`, which [`split`] made long enough.
fn at<const N: usize>(header: &[u8], at: usize) -> [u8; N] {
    let mut bytes = [0; N];
    bytes.copy_from_slice(&header[at..at + N]);
    bytes
}

impl LinkMessage {
    /// The message `payload` is.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a payload shorter than its header, or attributes
    /// that overrun it.
    pub fn read(payload: &[u8]) -> Result<Self, Malformed> {
        let (header, attributes) = split(payload, LINK_HEADER)?;
        Ok(Self {
            family: header[0],
            link_type: u16::from_ne_bytes(at(header, 2)),
            index: u32::from_ne_bytes(at(header, 4)),
            flags: u32::from_ne_bytes(at(header, 8)),
            change: u32::from_ne_bytes(at(header, 12)),
            attributes,
        })
    }

    /// Its bytes, appended to `bytes`.
    pub fn write(&self, bytes: &mut Buffer) {
        bytes.extend_from_slice(&[self.family, 0]);
        bytes.extend_from_slice(&self.link_type.to_ne_bytes());
        bytes.extend_from_slice(&self.index.to_ne_bytes());
        bytes.extend_from_slice(&self.flags.to_ne_bytes());
        bytes.extend_from_slice(&self.change.to_ne_bytes());
        bytes.extend_from_slice(&self.attributes);
    }
}

impl AddressMessage {
    /// The message `payload` is.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a payload shorter than its header, or attributes
    /// that overrun it.
    pub fn read(payload: &[u8]) -> Result<Self, Malformed> {
        let (header, attributes) = split(payload, ADDRESS_HEADER)?;
        Ok(Self {
            family: header[0],
            prefix_length: header[1],
            flags: header[2],
            scope: header[3],
            index: u32::from_ne_bytes(at(header, 4)),
            attributes,
        })
    }

    fn write(&self, bytes: &mut Buffer) {
        bytes.extend_from_slice(&[self.family, self.prefix_length, self.flags, self.scope]);
        bytes.extend_from_slice(&self.index.to_ne_bytes());
        bytes.extend_from_slice(&self.attributes);
    }
}

impl RouteMessage {
    /// The message `payload` is.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a payload shorter than its header, or attributes
    /// that overrun it.
    pub fn read(payload: &[u8]) -> Result<Self, Malformed> {
        let (header, attributes) = split(payload, ROUTE_HEADER)?;
        Ok(Self {
            family: header[0],
            destination_length: header[1],
            source_length: header[2],
            type_of_service: header[3],
            table: header[4],
            protocol: header[5],
            scope: header[6],
            kind: header[7],
            flags: u32::from_ne_bytes(at(header, 8)),
            attributes,
        })
    }

    fn write(&self, bytes: &mut Buffer) {
        bytes.extend_from_slice(&[
            self.family,
            self.destination_length,
            self.source_length,
            self.type_of_service,
            self.table,
            self.protocol,
            self.scope,
            self.kind,
        ]);
        bytes.extend_from_slice(&self.flags.to_ne_bytes());
        bytes.extend_from_slice(&self.attributes);
    }
}

impl RuleMessage {
    /// The message `payload` is.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a payload shorter than its header, or attributes
    /// that overrun it.
    pub fn read(payload: &[u8]) -> Result<Self, Malformed> {
        let (header, attributes) = split(payload, RULE_HEADER)?;
        Ok(Self {
            family: header[0],
            destination_length: header[1],
            source_length: header[2],
            type_of_service: header[3],
            table: header[4],
            // `res1` and `res2`, reserved, between.
            action: header[7],
            flags: u32::from_ne_bytes(at(header, 8)),
            attributes,
        })
    }

    fn write(&self, bytes: &mut Buffer) {
        bytes.extend_from_slice(&[
            self.family,
            self.destination_length,
            self.source_length,
            self.type_of_service,
            self.table,
            0,
            0,
            self.action,
        ]);
        bytes.extend_from_slice(&self.flags.to_ne_bytes());
        bytes.extend_from_slice(&self.attributes);
    }
}

impl NeighbourMessage {
    /// The message `payload` is.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a payload shorter than its header, or attributes
    /// that overrun it.
    pub fn read(payload: &[u8]) -> Result<Self, Malformed> {
        let (header, attributes) = split(payload, NEIGHBOUR_HEADER)?;
        Ok(Self {
            family: header[0],
            index: u32::from_ne_bytes(at(header, 4)),
            state: u16::from_ne_bytes(at(header, 8)),
            flags: header[10],
            kind: header[11],
            attributes,
        })
    }

    fn write(&self, bytes: &mut Buffer) {
        bytes.extend_from_slice(&[self.family, 0, 0, 0]);
        bytes.extend_from_slice(&self.index.to_ne_bytes());
        bytes.extend_from_slice(&self.state.to_ne_bytes());
        bytes.extend_from_slice(&[self.flags, self.kind]);
        bytes.extend_from_slice(&self.attributes);
    }
}

/// An IP address of `family` as an attribute holds it: four bytes of
/// IPv4, sixteen of IPv6.
///
/// # Errors
///
/// [`Malformed`] for a value of another size than its family's, and a
/// family that is no IP family.
pub fn ip_address(family: u8, value: &[u8]) -> Result<IpAddr, Malformed> {
    match family {
        family::INET => <[u8; 4]>::try_from(value)
            .map(IpAddr::from)
            .map_err(|_| Malformed),
        family::INET6 => <[u8; 16]>::try_from(value)
            .map(IpAddr::from)
            .map_err(|_| Malformed),
        _ => Err(Malformed),
    }
}

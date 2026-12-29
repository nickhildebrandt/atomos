// SPDX-License-Identifier: Apache-2.0

//! Logical networks: what this machine is on each of them.
//!
//! Names are logical — `private`, `external`, `guest` — never `eth0`. The file
//! describes networks; which socket each one is gets decided by the installer
//! against the machine in front of it — or written here, as `socket:`, when it is
//! the same on every machine the file builds (Q-119).
//!
//! A network can be a VLAN, and ideally is: then a switch can simply be
//! plugged in and several networks share one physical interface without the
//! configuration changing shape.
//!
//! Every address written here is IPv4: atomos serves, switches and routes
//! IPv4 alone (F06, Q-570). IPv6 is learnt, never written, and only where
//! the machine joins a network somebody else runs as a client
//! ([`crate::ipv6::permitted`], A-6).

use std::collections::BTreeSet;

use atomos_ip_address::{Prefix, Scope};
use atomos_network_plan::{Authentication, Renewal};
use atomos_objects::NetworkControl;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::dns::Told;
use super::firewall::{Connections, Rated};
use super::units::Rate;
use super::vault_ref::VaultRef;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// One network, as the machine is on it: the project's network and the
/// machine's attachment to it, assembled ([`crate::project::assemble_every`]) --
/// never read from text.
#[derive(Debug, Clone)]
pub struct Network {
    /// Logical name, used everywhere else in the file to refer to this network.
    pub name: Spanned<String>,

    /// What this machine is on this network.
    pub role: Spanned<Role>,

    /// How the machine comes by its address here, read once as the
    /// project's machines are assembled: handed by the network's DHCP,
    /// given by the session its `pppoe` block dials, or written, with its
    /// prefix length.
    pub address: Spanned<Addressing>,

    /// The VLAN id this network is carried under.
    ///
    /// **Required for a network this machine runs**, and optional for one it
    /// joins ([§11c]). The id belongs to the *network*, not to this machine's
    /// wiring: two machines on it have to agree about the number, because that
    /// is what the switch between them is configured with, and this file is
    /// where they agree.
    ///
    /// Whether this machine's socket carries it tagged or untagged is a
    /// different question and a hardware one — the installer records it
    /// against the machine in front of it. "Untagged here" is not the absence
    /// of an id.
    ///
    /// [§11c]: ../../../../CONTRIBUTING.md
    pub vlan: Option<Spanned<u16>>,

    /// The provider's router, beside a fixed address on a network the
    /// internet is behind (Q-275, Q-330): the machine's way out, which a
    /// provider handing out a fixed address names with it, and nothing else
    /// can say.
    pub gateway: Option<Spanned<String>>,

    /// Its place among the machine's ways out, where it has several
    /// (Q-272, multi-WAN): `1` the one it goes out by while it can, `2` the
    /// next, and so on -- fibre before DSL before LTE. Written on each of
    /// several, and on no way out that is the machine's only one.
    pub priority: Option<Spanned<u8>>,

    /// What the internet is to this network (Q-330): not behind it, the
    /// default; behind it without reaching in; or reaching in.
    ///
    /// Kept with where it was written, so that a refusal or a claim about it
    /// can point at that line; read it through [`Network::internet`],
    /// [`Network::reaches_internet`] and [`Network::marked_exposed`].
    pub internet: Option<Spanned<Internet>>,

    /// Its addresses, `192.168.1.0/24`, on a network somebody else runs and
    /// hands this machine an address on: what the firewall accepts an inward
    /// service from where the internet is behind the network (Q-330). A
    /// fixed address says it with its prefix length.
    pub range: Option<Spanned<String>>,

    /// The subdomain this network answers under, below the instance's domain.
    /// Only a network we serve has one, because only there do we run the DNS;
    /// one that hands addresses out and declares none answers under its name
    /// ([`Network::own_subdomain`]).
    pub subdomain: Option<Spanned<String>>,

    /// The range handed out on this network. Only for a network we serve.
    pub dhcp: Option<Dhcp>,

    /// What atomos does not serve on this network of all it would, as the
    /// project says of the network: DNS, NTP or both (roadmap M3.172). Only
    /// for a network we serve; read through [`Network::served`].
    pub without: Vec<Spanned<Served>>,

    /// A wireless network to join. Only for a network somebody else runs.
    pub wifi: Option<Wifi>,

    /// What a `PPPoE` session needs to log in: written in the machine's
    /// file, it is where the address comes from.
    pub pppoe: Option<Pppoe>,

    /// The socket this network is on, when it is the same on every machine
    /// this file builds: a hardware address, the PCI slot as udev writes it
    /// (`pci-0000:03:00.0`), or a bond under `bonds` (Q-119). Left out, the
    /// machine's settings say it -- the installer's, or `--settings` -- and a
    /// network bound here is bound there no more.
    pub socket: Option<Spanned<String>>,

    /// Whether the network arrives on that socket with its VLAN tag. Only, and
    /// always, beside `socket`: exactly one network arrives untagged on a socket,
    /// and which one is not guessed.
    pub tagged: Option<Spanned<bool>>,

    /// What a network this machine runs keeps apart (Q-199 as changed by
    /// Q-492): its clients, the standard and never written, or `none`, its
    /// clients reaching each other through it -- a weakening, acknowledged.
    /// A property of the network, whatever joins it: `WireGuard`'s peers are
    /// its clients like any other. Kept apart, a client reaches another only
    /// through this machine, on what a machine of the project there opens to
    /// the network; on a wire, what the switch carries between two clients
    /// never comes here, so the switch must keep them apart too.
    pub isolation: Option<Spanned<Isolation>>,

    /// A limit on what its clients start through this machine, every route
    /// from it taken together, each way alike (Q-124's successor, roadmap
    /// M5.64): its provider's alone, as `isolation` is.
    pub rate: Option<Spanned<Rate>>,

    /// What its clients may send through the routes from it, held apart.
    pub upload: Option<Spanned<Rate>>,

    /// What may come back to them through those routes, held apart.
    pub download: Option<Spanned<Rate>>,

    /// What each of its clients may have forwarded through this machine,
    /// where it is not what every client may (Q-156's successor, roadmap
    /// M5.64): its provider's alone.
    pub connections: Option<Spanned<Connections>>,

    /// The other machines of its project on it, where this machine runs it:
    /// never in a file, told as the project's machines are assembled
    /// ([`crate::project::assemble_every`]), and answered by its resolver.
    pub neighbours: Vec<crate::project::Neighbour>,

    /// Where a machine of a project said this network is its way out
    /// (Q-272): never in a whole configuration's file, which says
    /// `internet`.
    pub way_out: Option<crate::error::Location>,

    /// The machine of its project that runs it, and answers this machine's
    /// name on it: never in a file, told as the project's machines are
    /// assembled.
    pub named_by: Option<crate::project::NamedBy>,

    /// Where its address is derived from its machine's name, on a network
    /// its project provides (projects.md, Addresses): never in a file, told
    /// as the project's machines are assembled, and said among its
    /// decisions.
    pub from_the_name: Option<crate::project::AddressFromName>,

    /// Whether the machine of its project that runs it keeps its clients
    /// apart (Q-492), where this machine is one of those clients: never in
    /// a file, told as the project's machines are assembled.
    pub kept_apart_by_its_provider: bool,

    /// Whether nothing wrote its address: derived where atomos knows it --
    /// a provider's, from the range; a session's, from its `pppoe` block --
    /// or asked of the network's DHCP, and said among its decisions (D8).
    pub address_derived: bool,
}

/// The unit of `atomos-node observe-isolation`, which watches the networks
/// a machine is a client of whose provider keeps their clients apart for a
/// device that reaches it directly ([`crate::schema::Config::observed_apart`],
/// roadmap M5.74).
pub const OBSERVER_UNIT: &str = "atomos-node-isolation.service";

/// The unit of `atomos-node observe-overlap`, which watches the ways out a
/// lease numbers for a network that overlaps what a tunnel of the project
/// carries ([`crate::schema::Config::observed_for_overlap`], attack-r7-1).
pub const OVERLAP_UNIT: &str = "atomos-node-overlap.service";

/// How far apart two ways out's default routes are for one place between
/// their priorities (Q-272): a round hundred, NetworkManager's own for a
/// wired network.
pub const METRIC_PER_PLACE: u32 = 100;

/// Where the routing tables of several ways out begin (Q-272): each way out
/// of several keeps its routes in a table of its own, this and its
/// `priority` -- the firewall's mark for it is the same number, as
/// `WireGuard`'s own rule-based routing has it. Above the 255 a table id
/// was once limited to, and so clear of `main`, `local` and `default`.
pub const ROUTE_TABLES: u32 = 1_000;

/// The routing rules of a way out of several, each at this and its
/// `priority`, all after `main` (32,766), which then holds no default route:
/// its neighbours on its own network, the subnets of its table without its
/// default (`suppress_prefixlength 0`), before any way out's default --
pub const RULE_NEIGHBOURS: u32 = 33_000;

/// -- what the firewall marked as its own, by the mark that is its table: a
/// packet that arrived by it, asked about by the firewall's reverse-path
/// check, and one this machine sends from its address there, so that it
/// leaves by the way out it is an answer through --
pub const RULE_MARKED: u32 = 34_000;

/// -- and its table whole, in the order the priorities say: the first's
/// default while its link is up, the next's when it is not.
pub const RULE_IN_ITS_PLACE: u32 = 35_000;

// A tunnel's table is clear of every place's, a priority's byte past
// `ROUTE_TABLES`, and its rule asked before every place's, which a lease's
// routes on one of several ways out are in (attack-r7-1).
const _: () = assert!(
    ROUTE_TABLES + 255 < atomos_network_plan::TUNNEL_TABLES
        && atomos_network_plan::RULE_TUNNELS + atomos_network_plan::TUNNELS_AT_MOST
            < RULE_NEIGHBOURS
);

/// A `WireGuard` tunnel of a machine and the prefixes it carries
/// ([`crate::schema::Config::carried`]): what no route of a DHCP lease may
/// take traffic for, however specific (attack-r7-1, `TunnelVision`,
/// CVE-2024-3661). Each prefix is in a routing table of the tunnel's own,
/// asked by a rule before `main` (`atomos_network_plan::TUNNEL_TABLES`,
/// `atomos_network_plan::RULE_TUNNELS`), and refused by the firewall on every
/// link but the tunnel's, so that a tunnel not up sends its prefixes
/// nowhere else either. A cluster member's pods' tunnel, flannel's, is one
/// too: its routes are flannel's own, in `main`, and the firewall's refusal
/// is what holds its pods' range (the coordinator's ruling on attack-r7-1's
/// finding, 2026-12-30, form (c)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    /// The tunnel's interface.
    pub interface: String,
    /// The prefixes it carries, each its network's.
    pub prefixes: Vec<Prefix>,
    /// The other links what it carries may leave by, each as nftables
    /// names an interface -- a name, or the start of names and a `*`:
    /// none for a tunnel of the project's; for the pods' tunnel, the
    /// bridge a member's own pods are on and their own interfaces.
    pub beside: Vec<String>,
}

impl Carried {
    /// What the tunnel `interface` carries among `carried`: nothing for an
    /// interface that is no tunnel's.
    #[must_use]
    pub fn of(carried: &[Self], interface: &str) -> Vec<Prefix> {
        carried
            .iter()
            .filter(|tunnel| tunnel.interface == interface)
            .flat_map(|tunnel| tunnel.prefixes.iter().copied())
            .collect()
    }
}

/// The network backend's unit, NetworkManager's: the unit the
/// networkmanager module changes and the firewall module holds back until
/// the ruleset is loaded, and the claims ask about.
pub const BACKEND_UNIT: &str = "NetworkManager.service";

/// How a machine comes by its address on a network: one of three ways, told
/// apart by their variant and never by their text. A file writes `dhcp` or
/// an address in `networks.address`, and a session by its `pppoe` block
/// alone; the image's files say it as [`Addressing`]'s `Display` writes it,
/// which [`FromStr`](std::str::FromStr) reads back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Addressing {
    /// The network's DHCP server hands it one, and with it a router and a
    /// resolver.
    Dhcp,
    /// The session the machine dials hands it one, and with it a resolver
    /// (Q-112).
    Pppoe,
    /// It is written here: the machine's address, with the network's
    /// prefix length.
    Fixed(Fixed),
}

impl Addressing {
    /// What its text is: what `networks.address` may say.
    pub const EXPECTED: &str =
        "dhcp, pppoe, or an IPv4 address with a prefix length such as 192.168.10.1/24";

    /// The address written here, where it is one.
    #[must_use]
    pub fn fixed(self) -> Option<Fixed> {
        match self {
            Self::Fixed(fixed) => Some(fixed),
            Self::Dhcp | Self::Pppoe => None,
        }
    }
}

impl std::fmt::Display for Addressing {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dhcp => formatter.write_str("dhcp"),
            Self::Pppoe => formatter.write_str("pppoe"),
            Self::Fixed(fixed) => fixed.fmt(formatter),
        }
    }
}

impl std::str::FromStr for Addressing {
    type Err = super::units::Malformed;

    /// Read one back from the text its `Display` writes.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "dhcp" => Ok(Self::Dhcp),
            "pppoe" => Ok(Self::Pppoe),
            _ => text
                .parse()
                .map(Self::Fixed)
                .map_err(|_| super::units::Malformed {
                    expected: Self::EXPECTED,
                }),
        }
    }
}

/// An IPv4 address with a prefix length, `192.168.10.1/24`: a host's on a
/// network, as written. A prefix length is never longer than the address's
/// thirty-two bits, so that the network's mask is one. Its arithmetic is
/// the one vocabulary's ([`Prefix`], decision 0364).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fixed {
    /// The address and its prefix length: an IPv4 address's, as only
    /// [`parse_cidr`]'s reading makes one.
    prefix: Prefix,
}

impl Fixed {
    /// What its text is.
    pub const EXPECTED: &str = "an IPv4 address with a prefix length such as 192.168.10.1/24";

    /// The address alone.
    #[must_use]
    pub fn host(self) -> std::net::Ipv4Addr {
        ipv4(self.prefix.address())
    }

    /// The network's first address, its own: `192.168.10.0` for
    /// `192.168.10.1/24`.
    #[must_use]
    pub fn first(self) -> std::net::Ipv4Addr {
        ipv4(self.prefix.network().address())
    }

    /// The network's last address, its broadcast where it has one (a /31 and
    /// a /32 have none, RFC 3021): `192.168.10.255` for `192.168.10.1/24`.
    #[must_use]
    pub fn last(self) -> std::net::Ipv4Addr {
        ipv4(self.prefix.last())
    }

    /// The network of at most `length` bits that holds it: itself where it
    /// is as short, `192.168.10.0/24` within 16 bits `192.168.10.0/16`.
    #[must_use]
    pub fn within(self, length: u8) -> Self {
        Self {
            prefix: Prefix::new(self.prefix.address(), length.min(self.prefix.length()))
                .unwrap_or(self.prefix),
        }
    }

    /// Whether `address` is on the network.
    #[must_use]
    pub fn holds(self, address: std::net::Ipv4Addr) -> bool {
        self.prefix.contains(address.into())
    }

    /// The address's octets and the prefix length, as [`parse_cidr`] reads
    /// them from text.
    #[must_use]
    pub fn cidr(self) -> ([u8; 4], u8) {
        (self.host().octets(), self.prefix.length())
    }

    /// The prefix length.
    #[must_use]
    pub fn prefix(self) -> u8 {
        self.prefix.length()
    }

    /// The network it is on: `192.168.10.1/24` is on `192.168.10.0/24`.
    #[must_use]
    pub fn network(self) -> Prefix {
        self.prefix.network()
    }

    /// Another host of the same network: `host` with this prefix length.
    #[must_use]
    pub fn with_host(self, host: std::net::Ipv4Addr) -> Self {
        Self {
            prefix: self.prefix.at(host.into()),
        }
    }

    /// The host alone, a network of its own address: `192.168.10.1/24` is
    /// `192.168.10.1/32`.
    #[must_use]
    pub fn alone(self) -> Self {
        Self {
            prefix: Prefix::host(self.prefix.address()),
        }
    }

    /// The network it is on, as configuration files write one:
    /// `192.168.10.1/24` is on `192.168.10.0/24`.
    #[must_use]
    pub fn subnet(self) -> String {
        self.network().to_string()
    }
}

/// `0.0.0.0/0`: every IPv4 address, the network of none of its own -- what
/// a reader that needs one where none is written takes.
impl Default for Fixed {
    fn default() -> Self {
        Self {
            prefix: Prefix::every(atomos_ip_address::Family::Ipv4),
        }
    }
}

/// An address a [`Fixed`] holds, which is IPv4's, as IPv4's.
#[expect(
    clippy::cast_possible_truncation,
    reason = "an IPv4 address's number is 32 bits, and a Fixed holds IPv4 alone"
)]
fn ipv4(address: std::net::IpAddr) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::from_bits(atomos_ip_address::number(address) as u32)
}

impl std::fmt::Display for Fixed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.prefix.fmt(formatter)
    }
}

impl std::str::FromStr for Fixed {
    type Err = super::units::Malformed;

    /// Read one from its text, as [`parse_cidr`] admits it.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        parse_cidr(text).ok_or(super::units::Malformed {
            expected: Self::EXPECTED,
        })
    }
}

/// What the internet is to a network (Q-330).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Internet {
    /// It is not behind the network. The default.
    None,
    /// It is behind the network and does not reach in: a router of
    /// somebody else's translates the addresses. The machine takes its
    /// default route there, and the network is an inward one, whose
    /// inward services are accepted from its own subnet alone.
    Outbound,
    /// It reaches in: a public address, a `PPPoE` session. A network the
    /// internet reaches into reaches the services named for it, and nothing
    /// else (Q-336).
    Exposed,
}

impl Shaped for Internet {
    const SHAPE: Shape = {
        let (Some(Self::None | Self::Outbound | Self::Exposed) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::None.word(),
                help: "It is not behind the network. The default.",
            },
            Word {
                word: Self::Outbound.word(),
                help: "It is behind the network and does not reach in: a router of somebody else's \
                    translates the addresses. The machine takes its default route there, and the \
                    network is an inward one, whose inward services are accepted from its own \
                    subnet alone.",
            },
            Word {
                word: Self::Exposed.word(),
                help: "It reaches in: a public address, a `PPPoE` session. A network the internet \
                    reaches into reaches the services named for it, and nothing else (Q-336).",
            },
        ]))
    };
}

impl Internet {
    /// Its name, as a file writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Outbound => "outbound",
            Self::Exposed => "exposed",
        }
    }
}

/// What a network keeps apart: whether its clients reach each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Isolation {
    /// Nothing: they reach each other, as the hosts on one wire do. A
    /// weakening, raised until it is acknowledged (Q-492).
    None,
    /// Its clients, the standard (Q-492): no device needs to talk to
    /// another directly, and nothing passes this machine from one of them
    /// to another but what a machine of the project there opens to the
    /// network. Never written: atomos's standard is written only to depart
    /// from it (decision 0100).
    Clients,
}

impl Shaped for Isolation {
    const SHAPE: Shape = {
        let (Some(Self::None | Self::Clients) | None) = None::<Self>;
        // `clients`, the standard written, is turned away at its line.
        Shape::Value(Value::Word(&[Word {
            word: "none",
            help: "Nothing: they reach each other, as the hosts on one wire do. A weakening, \
                raised until it is acknowledged (Q-492).",
        }]))
    };
}

/// A service atomos serves on a network a machine of the project provides,
/// chosen one by one (the owner, 2026-12-22 20:19, with the general rule of
/// 20:21; archreview-r18 R18-15; roadmap M3.172): every one of them by
/// default, each left out on its own -- DHCP by leaving out the network's
/// run, `dhcp`, which says what is handed out, and DNS and NTP by naming
/// them in its `without`. What follows from one left out is the readers'
/// of [`Network::served`]; a part left out is the person's own business.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Served {
    /// Addresses handed out (RFC 2131), by atomos's DHCP server.
    Dhcp,
    /// The network's names answered and its clients' questions resolved,
    /// by atomos's resolver.
    Dns,
    /// The time its clients set their clocks by, by atomos's time service.
    Ntp,
}

impl Served {
    /// Every service, once, in the order a set of them is said.
    pub const EVERY: [Self; 3] = [Self::Dhcp, Self::Dns, Self::Ntp];

    /// The word the configuration writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Dhcp => "dhcp",
            Self::Dns => "dns",
            Self::Ntp => "ntp",
        }
    }

    /// What it needs served beside it on its network, and why: what one
    /// needs comes with it, or neither stays (the owner, 2026-12-22 20:21).
    /// The time service is asked for by the name its certificate is for
    /// (NTS, Q-263), which atomos's resolver answers there.
    #[must_use]
    pub const fn need(self) -> Option<(Self, &'static str)> {
        match self {
            Self::Ntp => Some((
                Self::Dns,
                "its clients ask for the clock by the name its certificate is for, which the \
                 resolver answers",
            )),
            Self::Dhcp | Self::Dns => None,
        }
    }

    /// The control of the network it takes (decision 0276 point 1).
    #[must_use]
    pub const fn control(self) -> NetworkControl {
        match self {
            Self::Dhcp => NetworkControl::Dhcpv4,
            Self::Dns => NetworkControl::Dns,
            Self::Ntp => NetworkControl::Ntp,
        }
    }
}

impl Shaped for Served {
    const SHAPE: Shape = {
        let (Some(Self::Dhcp | Self::Dns | Self::Ntp) | None) = None::<Self>;
        // `dhcp`, left out by leaving out the network's run, is turned away
        // at its line.
        Shape::Value(Value::Word(&[
            Word {
                word: "dns",
                help: "The network's names answered and its clients' questions resolved, by \
                    atomos's resolver; left out only beside ntp, whose clients ask for the \
                    clock by name.",
            },
            Word {
                word: "ntp",
                help: "The time its clients set their clocks by, by atomos's time service.",
            },
        ]))
    };
}

/// A network's own subdomain (decision 0076), as the project's network and
/// a machine's both say it: the one it writes, else its name where it hands
/// addresses out (`pooled`) -- none where its DNS is left out (`dns_left_out`,
/// roadmap M3.172), since its names leave with the resolver that answers
/// them.
#[must_use]
pub fn subdomain_of<'a>(
    name: &'a Spanned<String>,
    written: Option<&'a Spanned<String>>,
    pooled: bool,
    dns_left_out: bool,
) -> Option<&'a Spanned<String>> {
    if dns_left_out {
        return None;
    }
    written.or_else(|| pooled.then_some(name))
}

impl Network {
    /// What atomos serves on it (roadmap M3.172), the one answer every
    /// reader asks -- the resolver, the time service, the DHCP server and
    /// what it hands out, the firewall's openings and the claims: nothing
    /// on a network this machine does not provide; on one it provides, DHCP
    /// where its run is written, and DNS and NTP unless its `without` names
    /// them.
    #[must_use]
    pub fn served(&self) -> BTreeSet<Served> {
        if self.role.value != Role::Provider {
            return BTreeSet::new();
        }
        Served::EVERY
            .into_iter()
            .filter(|service| match service {
                Served::Dhcp => self.dhcp.is_some(),
                Served::Dns | Served::Ntp => {
                    !self.without.iter().any(|without| without.value == *service)
                }
            })
            .collect()
    }

    /// Whether atomos serves `service` on it ([`Network::served`]).
    #[must_use]
    pub fn serves(&self, service: Served) -> bool {
        self.served().contains(&service)
    }

    /// The machine's own address on it, without its prefix length, where
    /// the file writes it: none where the network's DHCP or a dialled
    /// session hands it out. The one reading of it, for the bill, the
    /// neighbours told and every claim that names it.
    #[must_use]
    pub fn own_address(&self) -> Option<String> {
        self.address
            .value
            .fixed()
            .map(|fixed| fixed.host().to_string())
    }

    /// The rates what its clients start through this machine is held to,
    /// each way; `None` where it is held to none.
    #[must_use]
    pub fn rated(&self) -> Option<Rated<'_>> {
        Rated::of(
            self.rate.as_ref(),
            self.upload.as_ref(),
            self.download.as_ref(),
        )
    }

    /// What it keeps apart: its clients, the standard (Q-492), unless it
    /// writes `none`.
    #[must_use]
    pub fn isolation_or_default(&self) -> Isolation {
        self.isolation
            .as_ref()
            .map_or(Isolation::Clients, |isolation| isolation.value)
    }

    /// Whether this machine runs the network and keeps its clients apart
    /// (Q-492): one client reaches another only through it, and only what
    /// a machine of the project opens there.
    #[must_use]
    pub fn keeps_clients_apart(&self) -> bool {
        self.role.value == Role::Provider && self.isolation_or_default() == Isolation::Clients
    }

    /// The subdomain its own names are under, and where it has none: the one
    /// it declares, or, where it hands addresses out and declares none, its
    /// name (decision 0076). A client names itself, so its name is never
    /// directly under the instance's domain, where it could be a public one.
    /// None where atomos's resolver does not serve it ([`Served::Dns`]):
    /// its names leave with the resolver that answers them.
    #[must_use]
    pub fn own_subdomain(&self) -> Option<&Spanned<String>> {
        subdomain_of(
            &self.name,
            self.subdomain.as_ref(),
            self.dhcp.is_some(),
            self.without
                .iter()
                .any(|without| without.value == Served::Dns),
        )
    }

    /// The domain the names on it live under (decision 0076): its own
    /// subdomain ([`Network::own_subdomain`]) under the instance's domain,
    /// `instance` -- what its clients are told, and what a lease's name is
    /// qualified with. None where it has no subdomain of its own.
    #[must_use]
    pub fn names_domain(&self, instance: &str) -> Option<String> {
        self.own_subdomain()
            .map(|own| format!("{}.{instance}", own.value))
    }

    /// Whether this network is a `PPPoE` session, whose own device is the
    /// session's and runs over a port of a derived name (Q-112).
    #[must_use]
    pub fn dials(&self) -> bool {
        self.address.value == Addressing::Pppoe
    }

    /// The hardware address its socket is named by, where `socket` names it
    /// so (Q-119): what the machine is on it as, and what a server of the
    /// network recognises its lease by.
    #[must_use]
    pub fn hardware_address(&self) -> Option<&str> {
        self.socket
            .as_ref()
            .map(|socket| socket.value.as_str())
            .filter(|socket| atomos_network_plan::is_hardware_address(socket))
    }

    /// Whether its address is written here, rather than handed to it by DHCP
    /// or a `PPPoE` session.
    #[must_use]
    pub fn written_address(&self) -> bool {
        self.address.value.fixed().is_some()
    }

    /// What it tells this machine of a resolver to ask (Q-053): none where
    /// the machine provides it and serves its DNS, as it asks its own; one
    /// with the address where a DHCP server or a session hands that; its
    /// provider's address, where the project's machine that runs it tells
    /// it, beside a fixed address, and serves its DNS; and none beside a
    /// fixed address on a network whose DNS nobody here serves (roadmap
    /// M3.172) -- nobody here runs it, or its provider leaves its DNS out,
    /// this machine among them. A `WireGuard` network of the machine's own
    /// is one it provides: a tunnel's end is its provider (Q-132).
    #[must_use]
    pub fn told(&self) -> Told<'_> {
        if self.role.value == Role::Provider {
            return if self.serves(Served::Dns) {
                Told::Provided
            } else {
                Told::Nothing
            };
        }
        match (self.address.value, &self.named_by) {
            (Addressing::Dhcp | Addressing::Pppoe, _) => Told::Handed,
            (Addressing::Fixed(_), Some(runs)) => runs
                .resolver
                .as_deref()
                .map_or(Told::Nothing, Told::ByItsProvider),
            (Addressing::Fixed(_), None) => Told::Nothing,
        }
    }

    /// What the internet is to it, written or defaulted (Q-330).
    #[must_use]
    pub fn internet(&self) -> Internet {
        self.internet
            .as_ref()
            .map_or(Internet::None, |internet| internet.value)
    }

    /// Where it says the internet reaches into it, when it does: the
    /// network the public address comes from.
    #[must_use]
    pub fn marked_exposed(&self) -> Option<&Spanned<Internet>> {
        self.internet
            .as_ref()
            .filter(|internet| internet.value == Internet::Exposed)
    }

    /// Where it says the internet is behind it, reaching in or not, when it
    /// does: a way out, which the machine's default route leaves by.
    #[must_use]
    pub fn reaches_internet(&self) -> Option<&Spanned<Internet>> {
        self.internet
            .as_ref()
            .filter(|internet| internet.value != Internet::None)
    }

    /// Whether it is a way out: the internet behind it, reaching in or not
    /// -- a network of somebody else's, as no network this machine runs has
    /// the internet behind it (Q-330).
    #[must_use]
    pub fn is_way_out(&self) -> bool {
        self.reaches_internet().is_some()
    }

    /// The metric of its default route, which its `priority` says (Q-272):
    /// a hundred for each place, the first's 100, the next's 200 -- the
    /// kernel takes the lowest of the routes it has, so that the next is
    /// taken when the first is gone, and the first again when it is back.
    /// None where it says no priority: NetworkManager's own, for a machine's
    /// one way out.
    #[must_use]
    pub fn route_metric(&self) -> Option<u32> {
        self.priority
            .as_ref()
            .filter(|_| self.is_way_out())
            .map(|priority| u32::from(priority.value) * METRIC_PER_PLACE)
    }

    /// The routing table of its own, and the firewall's mark for it, where
    /// it is one of several ways out: [`ROUTE_TABLES`] and its `priority`
    /// (Q-272). None for a machine's one way out, whose routes are `main`'s.
    #[must_use]
    pub fn route_table(&self) -> Option<u32> {
        self.priority
            .as_ref()
            .filter(|_| self.is_way_out())
            .map(|priority| ROUTE_TABLES + u32::from(priority.value))
    }

    /// The subnet an inward service on it is accepted from where the
    /// internet is behind it (Q-330): its `range`, or a fixed address's
    /// network. `None` where it is handed an address and says no range.
    #[must_use]
    pub fn inward_subnet(&self) -> Option<String> {
        match &self.range {
            Some(range) => subnet(&range.value),
            None => self.address.value.fixed().map(Fixed::subnet),
        }
    }
}

/// Whether `value` is a network's range: its first address and prefix
/// length, no host bit set, a /30 at the most -- so that it has a host
/// beside this machine's address.
#[must_use]
pub fn a_range(value: &str) -> bool {
    parse_cidr(value).is_some_and(|range| range.host() == range.first() && range.prefix() <= 30)
}

/// What a `PPPoE` session logs in with.
///
/// A block rather than two fields on the network, like `dhcp` and `wifi`: the
/// two only mean anything together, and one of them is a secret — which is the
/// same shape `wifi` already has for its passphrase.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pppoe {
    /// The account name the provider issued. Often an address-shaped thing.
    pub username: Spanned<String>,

    /// The password, as a vault reference. Never the password itself.
    pub password: Spanned<VaultRef>,

    /// The methods the session proves who it is by
    /// ([`atomos_network_plan::Authentication`]): left out, CHAP with MD5
    /// alone, the standard (A-7, the owner 2026-12-18), and never written
    /// -- atomos's standard is written only to depart from it (decision
    /// 0100). `pap` admits PAP beside it where the provider insists on it,
    /// a weakening held until the project acknowledges
    /// `pppoe-password-in-the-clear` for the network (Q-547's answer).
    /// MS-CHAPv1, EAP and MS-CHAPv2 are refused at their line (M4.29,
    /// Q-547's answer).
    #[serde(default)]
    pub authentication: Option<Spanned<Authentication>>,

    /// When the session is renewed before its provider's deadline
    /// ([`atomos_network_plan::Renewal`], roadmap M21.33, Q-588): left out,
    /// in the span of the day the machine learnt to be its quietest, the
    /// standard, and never written -- `learnt` written is refused (decision
    /// 0100). `never` leaves the session to the provider's own cut; a span
    /// of the day, `03:00-05:00` in the machine's timezone, across midnight
    /// where it ends before it begins, is when a person knows the line is
    /// idle. Read by the plan's one reader of a renewal, which refuses
    /// anything else at its line.
    #[serde(default)]
    pub renewal: Option<Spanned<Renewal>>,
}

impl Pppoe {
    /// The methods the session admits: CHAP alone unless `pap` is written.
    #[must_use]
    pub fn methods(&self) -> Authentication {
        self.authentication
            .as_ref()
            .map_or_else(Authentication::default, |written| written.value)
    }

    /// When the session is renewed: learnt unless `renewal` is written.
    #[must_use]
    pub fn renewal(&self) -> Renewal {
        self.renewal
            .as_ref()
            .map_or_else(Renewal::default, |written| written.value)
    }
}

/// The name of the port a `PPPoE` network's session runs over (Q-112): the
/// network's name and `_port`, the name shortened rather than the suffix so
/// that the whole fits the kernel's fifteen characters.
///
/// The settings crate writes the same rule for the profiles it makes, and a
/// test where both are read keeps them one rule.
#[must_use]
pub fn pppoe_port(network: &str) -> String {
    derived(network, "_port")
}

/// The name of the VLAN device a tagged `PPPoE` network's session runs over
/// (Q-121).
#[must_use]
pub fn pppoe_vlan(network: &str) -> String {
    derived(network, "_vlan")
}

/// The name of the `WireGuard` interface beside a network with a wire, which
/// an access's peers are on (Q-132): the network's name and `-wg`, shortened
/// as the kernel's fifteen characters require. No network's name ends in
/// it, so that it is never another network's; two networks whose names
/// shorten alike are refused by the check.
#[must_use]
pub fn beside_the_wire(network: &str) -> String {
    derived(network, "-wg")
}

fn derived(network: &str, suffix: &str) -> String {
    let room = 15 - suffix.len();
    let cut = network
        .char_indices()
        .nth(room)
        .map_or(network, |(at, _)| &network[..at]);
    format!("{cut}{suffix}")
}

impl Described for Pppoe {
    const BLOCK: &'static Block = {
        let (username, password, authentication, renewal) = match None::<&Self> {
            Some(Self {
                username,
                password,
                authentication,
                renewal,
            }) => (
                Some(username),
                Some(password),
                Some(authentication),
                Some(renewal),
            ),
            None => (None, None, None, None),
        };
        &Block {
            name: "Pppoe",
            help: "What a `PPPoE` session logs in with. A block rather than two fields on the \
                network, like `dhcp` and `wifi`: the two only mean anything together, and one of \
                them is a secret \u{2014} which is the same shape `wifi` already has for its \
                passphrase.",
            closed: true,
            fields: &[
                Field::of(
                    username,
                    "username",
                    Kind::Fact,
                    Absence::Refused("the account the provider issued; atomos cannot know it"),
                    "The account name the provider issued. Often an address-shaped thing.",
                ),
                Field::of(
                    password,
                    "password",
                    Kind::Fact,
                    Absence::Refused("the account's password, in the vault; atomos cannot know it"),
                    "The password, as a vault reference. Never the password itself.",
                ),
                Field::of(
                    authentication,
                    "authentication",
                    Kind::Standard,
                    Absence::Standard(
                        "CHAP alone, the standard (A-7): the session proves itself by CHAP with \
                            MD5; written only as `pap`, which admits PAP beside it where the \
                            provider insists, the password in the clear \
                            (`pppoe-password-in-the-clear`); `chap` written states nothing, and is \
                            turned away (Q-547's answer)",
                    ),
                    "The methods the session proves who it is by. Left out, CHAP with MD5 alone, \
                        the standard, and never written. `pap` admits PAP beside it where the \
                        provider insists on it, a weakening held until the project acknowledges \
                        `pppoe-password-in-the-clear` for the network (Q-547's answer). \
                        MS-CHAPv1, EAP and MS-CHAPv2 are refused at their line (M4.29).",
                ),
                Field::of(
                    renewal,
                    "renewal",
                    Kind::Standard,
                    Absence::Standard(
                        "learnt, the standard (Q-588): the session is renewed before its \
                            provider's deadline, where one was learnt, in the span of the day the \
                            machine learnt to be its quietest; written only to depart from it, as \
                            `never`, the provider's own cut alone, or a span of the day, \
                            `03:00-05:00`; `learnt` written states nothing, and is turned away",
                    ),
                    "When the session is renewed before its provider's deadline (roadmap \
                        M21.33, Q-588). Left out, in the span of the day the machine learnt to \
                        be its quietest, the standard, and never written. `never` leaves the \
                        session to the provider's own cut; a span of the day, `03:00-05:00` in \
                        the machine's timezone, across midnight where it ends before it begins, \
                        is when a person knows the line is idle.",
                ),
            ],
        }
    };
}

/// The methods a session admits, as a file writes them: `pap` alone, the
/// one departure from the standard ([`atomos_network_plan::Authentication`];
/// `chap`, the standard written, is refused at its line).
impl Shaped for Authentication {
    const SHAPE: Shape = {
        let (Some(Self::Chap | Self::ChapAndPap) | None) = None::<Self>;
        Shape::Value(Value::Word(&[Word {
            word: "pap",
            help: "CHAP with MD5, and PAP, the password in the clear, where the access \
                concentrator insists on it: admitted only with `pppoe-password-in-the-clear` \
                acknowledged.",
        }]))
    };
}

/// When a session is renewed, as a file writes it: `never`, or a span of
/// the day, `03:00-05:00` ([`atomos_network_plan::Renewal`]; `learnt`, the
/// standard written, is refused at its line) -- text the plan's one reader
/// of a renewal reads further.
impl Shaped for Renewal {
    const SHAPE: Shape = Shape::Value(Value::Renewal);
}

/// What this machine is on a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Somebody else runs this network and we are on it.
    Consumer,
    /// We run this network: we address it, serve DHCP and answer DNS.
    Provider,
}

impl Shaped for Role {
    const SHAPE: Shape = {
        let (Some(Self::Consumer | Self::Provider) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "consumer",
                help: "Somebody else runs this network and we are on it.",
            },
            Word {
                word: "provider",
                help: "We run this network: we address it, serve DHCP and answer DNS.",
            },
        ]))
    };
}

/// The addresses handed out on a network we serve.
#[derive(Debug, Clone)]
pub struct Dhcp {
    /// First and last address, inclusive: `192.168.10.100-192.168.10.200`.
    pub range: Spanned<String>,
}

/// A wireless network to join.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wifi {
    /// The network name as it is broadcast.
    pub ssid: Spanned<String>,

    /// The passphrase, as a vault reference. Never the passphrase itself.
    pub passphrase: Spanned<VaultRef>,
}

impl Described for Wifi {
    const BLOCK: &'static Block = {
        let (ssid, passphrase) = match None::<&Self> {
            Some(Self { ssid, passphrase }) => (Some(ssid), Some(passphrase)),
            None => (None, None),
        };
        &Block {
            name: "Wifi",
            help: "A wireless network to join.",
            closed: true,
            fields: &[
                Field::of(
                    ssid,
                    "ssid",
                    Kind::Fact,
                    Absence::Refused("the radio network's name; atomos cannot know it"),
                    "The network name as it is broadcast.",
                ),
                Field::of(
                    passphrase,
                    "passphrase",
                    Kind::Fact,
                    Absence::Refused(
                        "the radio network's key, in the vault; atomos cannot know it",
                    ),
                    "The passphrase, as a vault reference. Never the passphrase itself.",
                ),
            ],
        }
    };
}

/// That every secret a network needs is a vault reference and not the secret
/// itself.
///
/// Asked before anything else in the file is: a passphrase typed where its
/// reference belongs is the one mistake whose error must not wait behind
/// another, which would leave it in the file -- and in whatever the file is
/// committed to -- while the other is fixed.
///
/// # Errors
///
/// The first [`Error::Invalid`], naming the field and never the value.
pub(super) fn secrets(path: &str, networks: &[Network]) -> Result<(), Error> {
    for network in networks {
        if let Some(wifi) = &network.wifi {
            super::vault_ref::validate(path, "networks.wifi.passphrase", &wifi.passphrase)?;
        }
        if let Some(pppoe) = &network.pppoe {
            super::vault_ref::validate(path, "networks.pppoe.password", &pppoe.password)?;
        }
    }
    Ok(())
}

/// Check every declared network on its own terms.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(
    path: &str,
    networks: &[Network],
    bonds: &[super::bonds::Bond],
    tunnels: &[&str],
) -> Result<(), Error> {
    for network in networks {
        validate_name(path, &network.name)?;
        validate_socket(path, network, bonds)?;
        validate_address(path, network)?;
        validate_gateway(path, network)?;
        match &network.vlan {
            Some(vlan) => validate_vlan(path, vlan)?,
            // A WireGuard network of its own is carried by no wire, so by no
            // VLAN either (Q-132).
            None if tunnels.contains(&network.name.value.as_str()) => {}
            None => validate_vlan_is_declared(path, network)?,
        }
        if let Some(subdomain) = &network.subdomain {
            validate_label(path, subdomain, "networks.subdomain")?;
        }
        if let Some(dhcp) = &network.dhcp {
            validate_range(path, &dhcp.range)?;
        }
        if let Some(wifi) = &network.wifi {
            validate_ssid(path, &wifi.ssid)?;
        }
        if let Some(pppoe) = &network.pppoe {
            validate_pppoe_username(path, &pppoe.username)?;
            validate_pppoe_authentication(path, pppoe)?;
            validate_pppoe_renewal(path, pppoe)?;
        }
    }
    Ok(())
}

/// A session's `renewal: learnt` refused: the span of the day the machine
/// learns is the standard, written only to depart from it (decision 0100),
/// as `authentication: chap` is refused. Every other word that is no
/// renewal is refused where the field is read, by the plan's one reader of
/// a renewal.
fn validate_pppoe_renewal(path: &str, pppoe: &Pppoe) -> Result<(), Error> {
    let Some(written) = pppoe
        .renewal
        .as_ref()
        .filter(|written| written.value == Renewal::Learnt)
    else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(written),
        field: "networks.pppoe.renewal".to_owned(),
        problem: "the standard written: a session is renewed in the span of the day the machine \
                  learnt to be its quietest without it"
            .to_owned(),
        expected: "no `renewal`, for the span of the day the machine learns to be its quietest; \
                   `never`; or a span of the day, two times of day on 24 hours joined by `-` -- \
                   03:00-05:00, or 23:00-01:00 across midnight"
            .to_owned(),
        found: "renewal: learnt".to_owned(),
        remedy: "take it out: atomos's standard is written only to depart from it (Q-588, \
                 decision 0100)"
            .to_owned(),
    }
    .at())
}

/// A session's `authentication: chap` refused: CHAP alone is the standard,
/// written only to depart from it (decision 0100), and since Q-547's answer
/// no other set is left that `chap` would choose against -- a second
/// spelling of the field left out, refused rather than read (decision 0082).
fn validate_pppoe_authentication(path: &str, pppoe: &Pppoe) -> Result<(), Error> {
    let Some(written) = pppoe
        .authentication
        .as_ref()
        .filter(|written| written.value == Authentication::Chap)
    else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(written),
        field: "networks.pppoe.authentication".to_owned(),
        problem: "the standard written: a session proves itself by CHAP without it".to_owned(),
        expected: "no `authentication`, or `authentication: pap` where the provider takes \
                   nothing else"
            .to_owned(),
        found: "authentication: chap".to_owned(),
        remedy: "take it out: atomos's standard is written only to depart from it (Q-547's \
                 answer, decision 0100)"
            .to_owned(),
    }
    .at())
}

/// A name by the one grammar, at most fifteen characters: it becomes an
/// interface's alias, which the kernel holds to fifteen. Not one beginning
/// as a pod's interface's ([`super::units::not_a_pod_s`]), nor one ending in
/// `-wg`, which is the name another network's `WireGuard` interface takes
/// ([`beside_the_wire`]).
fn validate_name(path: &str, name: &Spanned<String>) -> Result<(), Error> {
    super::units::named(
        path,
        "networks.name",
        name,
        super::units::NETWORK_NAME,
        "becomes an interface's name; name the network by what it is -- private, \
         external, guests -- not by the socket it will end up on",
    )?;
    super::units::not_a_pod_s(path, "networks.name", name)?;
    if !name.value.ends_with("-wg") {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "networks.name".to_owned(),
        problem: "the name a network's WireGuard interface takes".to_owned(),
        expected: "a name that does not end in -wg".to_owned(),
        found: format!("{:?}", name.value),
        remedy: "the WireGuard devices beside a network's wire are on an interface of the \
                 network's name and -wg; name this network without it"
            .to_owned(),
    }
    .at())
}

/// A socket, and whether the network is tagged on it: the two together or
/// neither, and a socket written as a hardware address, a slot or the name
/// of a declared bond. A WLAN's socket is its radio, which carries the one network and no tag, so
/// it says nothing about tagging and is no bond.
fn validate_socket(
    path: &str,
    network: &Network,
    bonds: &[super::bonds::Bond],
) -> Result<(), Error> {
    let refused =
        |location, field: &str, problem: &str, expected: &str, found: String, remedy: &str| {
            crate::error::Invalid {
                path: path.to_owned(),
                location,
                field: field.to_owned(),
                problem: problem.to_owned(),
                expected: expected.to_owned(),
                found,
                remedy: remedy.to_owned(),
            }
            .at()
        };
    if network.wifi.is_some() {
        if let Some(tagged) = network.tagged.as_ref().filter(|tagged| tagged.value) {
            return Err(refused(
                at(tagged),
                "networks.tagged",
                "a WLAN tagged",
                "no `tagged` on a WLAN",
                "true".to_owned(),
                "a radio joins one network and carries it untagged: leave `tagged` out",
            ));
        }
        return match &network.socket {
            Some(socket) if !atomos_network_plan::is_socket(&socket.value) => Err(refused(
                at(socket),
                "networks.socket",
                "a WLAN on what is not a radio's socket",
                atomos_network_plan::A_SOCKET,
                format!("{:?}", socket.value),
                "a WLAN's socket is its radio: the card's hardware address, or its slot as \
                 ID_PATH -- a bond carries wires, not radios",
            )),
            _ => Ok(()),
        };
    }
    match (&network.socket, &network.tagged) {
        (None, None) => Ok(()),
        (None, Some(tagged)) => Err(refused(
            at(tagged),
            "networks.tagged",
            "tagged on no socket",
            "`tagged` beside a `socket`",
            tagged.value.to_string(),
            "`tagged` says how a socket carries the network: name the socket with `socket`, or \
             leave both to the machine's settings",
        )),
        (Some(socket), None) => Err(refused(
            at(socket),
            "networks.socket",
            "a socket without saying whether the network is tagged on it",
            "`tagged: false` for the one network that arrives untagged, `tagged: true` for \
             the others",
            format!("{:?}", socket.value),
            "exactly one network arrives untagged on a socket, and which one is written rather \
             than guessed",
        )),
        (Some(_), Some(tagged)) if tagged.value && network.vlan.is_none() => Err(refused(
            at(tagged),
            "networks.tagged",
            "tagged, and with no VLAN id to be tagged with",
            "`vlan:` beside `tagged: true`",
            "true".to_owned(),
            "a tagged network arrives under its id: write the id, or bind it untagged",
        )),
        (Some(socket), Some(_)) => {
            let value = &socket.value;
            if atomos_network_plan::is_socket(value)
                || bonds.iter().any(|bond| &bond.name.value == value)
            {
                return Ok(());
            }
            Err(refused(
                at(socket),
                "networks.socket",
                "not a socket, and no bond of that name",
                &format!(
                    "{}, or the name of a bond under `bonds`",
                    atomos_network_plan::A_SOCKET
                ),
                format!("{value:?}"),
                "name the socket by what does not change with the order the kernel found it in \
                 -- not `enp3s0`; `ip link` shows the address, `udevadm info` the slot as ID_PATH",
            ))
        }
    }
}

/// An address written here is one a host can hold, whatever the role: which
/// addresses those are is a fact about the address alone. That it is an
/// address at all, `dhcp` or a session is said as the machine is assembled,
/// where its text is read ([`unreadable_address`]).
fn validate_address(path: &str, network: &Network) -> Result<(), Error> {
    let Some(fixed) = network.address.value.fixed() else {
        return Ok(());
    };
    let (octets, prefix) = fixed.cidr();
    let Some(why) = not_a_host(octets, prefix) else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(&network.address),
        field: "networks.address".to_owned(),
        problem: format!("not an address an interface can hold: {why}"),
        expected: Addressing::EXPECTED.to_owned(),
        found: format!("{:?}", fixed.to_string()),
        remedy: "write the address this machine has on the network, conventionally the first \
                 one inside it, with the network's prefix length"
            .to_owned(),
    }
    .at())
}

/// The refusal of a machine's `networks.address` whose text, as assembled
/// with the network's prefix length where the project gives it, is not an
/// address or a way of getting one.
#[must_use]
pub(crate) fn unreadable_address(path: &str, written: &Spanned<String>, text: &str) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location: at(written),
        field: "networks.address".to_owned(),
        problem: "not an address or a way of getting one".to_owned(),
        expected: Addressing::EXPECTED.to_owned(),
        found: format!("{text:?}"),
        remedy: "an address without a prefix length does not say how large the network is"
            .to_owned(),
    }
    .at()
}

/// A gateway beside a fixed address on a way out -- a network the internet
/// is behind, reaching in or not -- and nowhere else (Q-275, Q-330): an
/// address of the network's that a host may hold, not this machine's own. A
/// provider that hands the address out by DHCP or over its session hands its
/// router with it.
fn validate_gateway(path: &str, network: &Network) -> Result<(), Error> {
    // A consumer's: a network this machine runs is never its way out, which
    // coherence refuses with its own reason.
    let written =
        network.address.value.fixed().filter(|_| {
            network.reaches_internet().is_some() && network.role.value == Role::Consumer
        });
    let fixed = written.is_some();
    let refused = |location, problem: String, expected: &str, found: String, remedy: &str| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: "networks.gateway".to_owned(),
            problem,
            expected: expected.to_owned(),
            found,
            remedy: remedy.to_owned(),
        }
        .at())
    };
    let Some(gateway) = &network.gateway else {
        if !fixed {
            return Ok(());
        }
        return refused(
            at(&network.address),
            format!(
                "a fixed address on {:?}, which the internet is behind, and no way out",
                network.name.value
            ),
            "gateway: the router the internet is behind, an address of the network's",
            "nothing".to_owned(),
            "a provider that hands out a fixed address names its router with it: write it \
             as `gateway:`, or take the address by DHCP",
        );
    };
    if !fixed {
        return refused(
            at(gateway),
            "a gateway where no fixed address is on a network the internet is behind".to_owned(),
            "no gateway: one is written beside a fixed address on a network whose `internet` \
             is outbound or exposed alone",
            format!("{:?}", gateway.value),
            "take it out: an address taken by DHCP, or a session dialled, comes with its \
             router, and a network that is not the way out has none",
        );
    }
    let fits = written.is_some_and(|own| {
        parse_octets(&gateway.value).is_some_and(|octets| {
            let address = std::net::Ipv4Addr::from(octets);
            address != own.host()
                && own.holds(address)
                && not_a_host(octets, own.prefix()).is_none()
        })
    });
    if fits {
        return Ok(());
    }
    refused(
        at(gateway),
        "not a router of the network the address is on".to_owned(),
        "an address of the network's, a host's, and not this machine's own",
        format!("{:?} beside {}", gateway.value, network.address.value),
        "write the router the provider named with the address",
    )
}

/// Why an address is nobody's, or `None` for one a host may have.
///
/// A /31 is the exception that has no network or broadcast address: both of
/// its addresses are the two ends of one link (RFC 3021), and a /32 is the one
/// address alone.
fn not_a_host(octets: [u8; 4], prefix: u8) -> Option<&'static str> {
    let address = std::net::IpAddr::from(octets);
    let ends = Prefix::new(address, prefix)
        .ok()
        .map(|link| (link.network().address(), link.last()));
    match atomos_ip_address::scope(octets.into()) {
        _ if prefix == 0 => Some("a /0 is every address there is, not a network to be on"),
        Scope::Unspecified => {
            Some("0.0.0.0/8 means this network as a source, never an address of its own")
        }
        Scope::Loopback => Some("127.0.0.0/8 is the loopback, which never leaves the machine"),
        Scope::Multicast => Some("224.0.0.0/4 is multicast: a group of listeners, not a host"),
        Scope::Reserved | Scope::Broadcast => {
            Some("240.0.0.0/4 is reserved, and 255.255.255.255 is every network's broadcast")
        }
        _ if prefix > 30 => None,
        _ if ends.is_some_and(|(first, _)| first == address) => {
            Some("the network's own address, which no host holds")
        }
        _ if ends.is_some_and(|(_, last)| last == address) => {
            Some("the network's broadcast address, which no host holds")
        }
        _ => None,
    }
}

/// A network this machine runs says which VLAN it is.
///
/// Not guessed, not derived, not left for the installer to invent: the number
/// is what a switch is configured with, and a network whose id lives only in
/// somebody's head is a network that stops working when a second machine joins
/// it (§11c).
///
/// A network this machine merely *joins* may leave it out. That id is somebody
/// else's to decide, and sometimes there is nothing to write down.
fn validate_vlan_is_declared(path: &str, network: &Network) -> Result<(), Error> {
    if network.role.value != Role::Provider {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(&network.name),
        field: "networks.vlan".to_owned(),
        problem: format!(
            "the {:?} network is one this machine runs and does not say which VLAN it is",
            network.name.value
        ),
        expected: "a vlan id, 1 to 4094".to_owned(),
        found: "nothing".to_owned(),
        remedy: "the id belongs to the network rather than to this machine's wiring: the switch \
                 on the other side is configured with it, and a second machine joining this \
                 network has to agree. Whether this machine's socket carries it tagged or \
                 untagged is the installer's business and not this file's"
            .to_owned(),
    }
    .at())
}

/// A `PPPoE` account name.
///
/// Whatever the provider issued, which is often shaped like an address and
/// sometimes like nothing at all — so what is checked is that it can be put on
/// a line in a configuration file: something, not too much of it, and no
/// whitespace or control characters to be lost at either end.
fn validate_pppoe_username(path: &str, username: &Spanned<String>) -> Result<(), Error> {
    let value = &username.value;
    let ok = !value.is_empty()
        && value.len() <= 255
        && value
            .chars()
            .all(|c| c.is_ascii_graphic() && c != '"' && c != '\\' && c != '\'');
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(username),
        field: "networks.pppoe.username".to_owned(),
        problem: "not a usable PPPoE account name".to_owned(),
        expected: "1 to 255 printable characters, without spaces, quotation marks of either \
                   kind or backslashes"
            .to_owned(),
        found: format!("{value:?}"),
        remedy: "it goes on a line of its own in a connection profile; a name with a space in \
                 it is a name that arrives as two"
            .to_owned(),
    }
    .at())
}

/// 802.1Q: 1 to 4094. Zero and 4095 are reserved.
pub(crate) fn validate_vlan(path: &str, vlan: &Spanned<u16>) -> Result<(), Error> {
    if (1..=4094).contains(&vlan.value) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(vlan),
        field: "networks.vlan".to_owned(),
        problem: "not a usable VLAN id".to_owned(),
        expected: "1 to 4094".to_owned(),
        found: vlan.value.to_string(),
        remedy: "0 and 4095 are reserved by 802.1Q. A network this machine only joins may \
                 leave the field out; one it runs may not"
            .to_owned(),
    }
    .at())
}

/// A single DNS label: letters, digits and hyphens, not at the ends.
pub(crate) fn validate_label(
    path: &str,
    label: &Spanned<String>,
    field: &str,
) -> Result<(), Error> {
    if super::lower_case_host(&label.value).is_some_and(|name| name.label_count() == 1) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(label),
        field: field.to_owned(),
        problem: "not a usable DNS label".to_owned(),
        expected: "one label of a-z, 0-9 and hyphen, at most 63 characters".to_owned(),
        found: format!("{:?}", label.value),
        remedy: "write the label alone; it is placed under the instance's domain, so a dot \
                 here would make a name nobody declared"
            .to_owned(),
    }
    .at())
}

/// `first-last`, both IPv4 addresses without a prefix length.
pub(crate) fn validate_range(path: &str, range: &Spanned<String>) -> Result<(), Error> {
    if parse_range(&range.value).is_some() {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(range),
        field: "networks.dhcp.range".to_owned(),
        problem: "not a usable address range".to_owned(),
        expected: "first and last address: 192.168.10.100-192.168.10.200".to_owned(),
        found: format!("{:?}", range.value),
        remedy: "both ends are plain addresses, and the first must not be above the last"
            .to_owned(),
    }
    .at())
}

/// 1 to 32 octets, and printable: an SSID with a control character in it is
/// not something anybody typed on purpose.
pub(crate) fn validate_ssid(path: &str, ssid: &Spanned<String>) -> Result<(), Error> {
    let value = &ssid.value;
    let ok = !value.is_empty() && value.len() <= 32 && !value.chars().any(char::is_control);
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(ssid),
        field: "networks.wifi.ssid".to_owned(),
        problem: "not a usable SSID".to_owned(),
        expected: "1 to 32 bytes, printable".to_owned(),
        found: format!("{value:?}"),
        remedy: "the SSID is what the access point broadcasts; copy it exactly".to_owned(),
    }
    .at())
}

/// An IPv4 address and prefix length, a host's on a network as written.
///
/// Written out rather than taken from a crate because the question is not
/// "does this parse" but "is this a sane thing to put on an interface", and
/// the rejections below are the whole reason it exists.
#[must_use]
pub fn parse_cidr(value: &str) -> Option<Fixed> {
    let (address, prefix) = value.split_once('/')?;
    // A leading zero refused here as in an octet: `/024` is `/24` to the
    // kernel, and an address is written the one way it writes it back.
    if prefix.len() > 1 && prefix.starts_with('0') {
        return None;
    }
    let prefix: u8 = decimal(prefix)?;
    // A length past the address's 32 bits is refused by the prefix itself.
    let prefix = Prefix::new(
        std::net::Ipv4Addr::from(parse_octets(address)?).into(),
        prefix,
    )
    .ok()?;
    Some(Fixed { prefix })
}

/// The network an address is on, as configuration files write one:
/// `192.168.10.1/24` is on `192.168.10.0/24`. The host part is cleared rather
/// than trusted to be zero; `None` for what is not an address.
#[must_use]
pub fn subnet(address: &str) -> Option<String> {
    parse_cidr(address).map(Fixed::subnet)
}

/// A number written in decimal digits and nothing else. Rust's own reading
/// takes `+24` as 24, and what goes into the files an image is made of is the
/// text as written, not the number it was read as.
pub(crate) fn decimal<T: std::str::FromStr>(text: &str) -> Option<T> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Four dotted octets, rejecting a leading zero — which some parsers read as
/// octal and others as decimal, and an address that means two things is worse
/// than one that means nothing.
#[must_use]
pub fn parse_octets(value: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut parts = value.split('.');
    for octet in &mut octets {
        let part = parts.next()?;
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        *octet = decimal(part)?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(octets)
}

/// `first-last`, as two addresses in host order, first not above last.
#[must_use]
pub fn parse_range(value: &str) -> Option<(u32, u32)> {
    let (first, last) = value.split_once('-')?;
    let first = u32::from_be_bytes(parse_octets(first)?);
    let last = u32::from_be_bytes(parse_octets(last)?);
    (first <= last).then_some((first, last))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_objects::NetworkControl;
    use proptest::prelude::*;

    use super::{Addressing, Fixed, Served};

    /// Verifies: REQ-RESOURCE-65. Technique: exhaustive over the three
    /// services. Oracle: specification (decision 0276 point 1's controls;
    /// the configuration's words; the owner's 20:21, what one needs comes
    /// with it -- NTS's name, Q-263) -- each written by its word, the
    /// catalogue's protocol of the same name, taking its control, and the
    /// time service alone needing another, the resolver.
    #[test]
    fn each_service_is_its_word_its_protocol_and_its_control() {
        let said: Vec<(&str, NetworkControl, Option<Served>)> = Served::EVERY
            .into_iter()
            .map(|service| {
                assert!(
                    crate::protocols::named(service.word()).is_some(),
                    "{}",
                    service.word()
                );
                (
                    service.word(),
                    service.control(),
                    service.need().map(|(need, _)| need),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                ("dhcp", NetworkControl::Dhcpv4, None),
                ("dns", NetworkControl::Dns, None),
                ("ntp", NetworkControl::Ntp, Some(Served::Dns)),
            ]
        );
    }

    /// Requirement: a fixed address's network, its ends and what it holds
    /// are the one vocabulary's (decision 0364), every check of the
    /// configuration asking them of it rather than of a mask. Technique:
    /// boundary values -- a /24, a /31 and a /32, which have no network or
    /// broadcast address of their own (RFC 3021), a wider network within
    /// and the default. Oracle: RFC 4632's arithmetic, written out.
    #[test]
    fn a_fixed_address_s_network_ends_and_hosts_are_its_prefix_s() {
        let fixed = |text: &str| text.parse::<Fixed>().expect("an address");
        for (text, first, last) in [
            ("192.168.10.1/24", [192, 168, 10, 0], [192, 168, 10, 255]),
            ("10.0.0.1/31", [10, 0, 0, 0], [10, 0, 0, 1]),
            ("10.0.0.1/32", [10, 0, 0, 1], [10, 0, 0, 1]),
            ("192.168.10.1/16", [192, 168, 0, 0], [192, 168, 255, 255]),
        ] {
            assert_eq!(fixed(text).first(), Ipv4Addr::from(first), "{text}");
            assert_eq!(fixed(text).last(), Ipv4Addr::from(last), "{text}");
            assert!(fixed(text).holds(Ipv4Addr::from(first)), "{text}");
            assert!(fixed(text).holds(Ipv4Addr::from(last)), "{text}");
        }
        let lan = fixed("192.168.10.1/24");
        assert!(!lan.holds(Ipv4Addr::new(192, 168, 11, 0)));
        assert!(!lan.holds(Ipv4Addr::new(192, 168, 9, 255)));
        assert_eq!(lan.within(16).subnet(), "192.168.0.0/16");
        assert_eq!(lan.within(30), lan);
        assert_eq!(Fixed::default().to_string(), "0.0.0.0/0");
        assert!(Fixed::default().holds(Ipv4Addr::BROADCAST));
    }

    #[test]
    fn each_way_of_having_an_address_is_read_back_from_the_text_it_is_written_as() {
        // Equivalence partitioning over the three variants, the oracle the
        // words `networks.address` takes and the address as the kernel writes
        // it with its prefix length.
        for (text, addressing) in [
            ("dhcp", Addressing::Dhcp),
            ("pppoe", Addressing::Pppoe),
            (
                "192.168.10.1/24",
                Addressing::Fixed("192.168.10.1/24".parse().expect("an address")),
            ),
        ] {
            assert_eq!(text.parse::<Addressing>(), Ok(addressing), "{text}");
            assert_eq!(addressing.to_string(), text);
        }
        let fixed: Fixed = "192.168.10.1/24".parse().expect("an address");
        assert_eq!(fixed.host(), Ipv4Addr::new(192, 168, 10, 1));
        assert_eq!(fixed.prefix(), 24);
        assert_eq!(fixed.cidr(), ([192, 168, 10, 1], 24));
        assert_eq!(Addressing::Fixed(fixed).fixed(), Some(fixed));
        assert_eq!(Addressing::Dhcp.fixed(), None);
        assert_eq!(Addressing::Pppoe.fixed(), None);
    }

    #[test]
    fn what_is_no_address_with_a_prefix_length_is_refused_with_what_one_is() {
        // Boundary values of the text: no prefix length, one too long, a
        // leading zero, an octet out of range, a word that is no way of
        // getting one.
        for text in [
            "192.168.10.1",
            "192.168.10.1/33",
            "192.168.10.1/024",
            "192.168.10.256/24",
            "static",
        ] {
            let refused = text.parse::<Addressing>().expect_err(text);
            assert_eq!(refused.expected, super::Addressing::EXPECTED, "{text}");
            assert_eq!(
                text.parse::<Fixed>().expect_err(text).expected,
                Fixed::EXPECTED,
                "{text}"
            );
        }
    }

    #[test]
    fn a_host_of_a_network_keeps_its_prefix_length_and_names_the_network_it_is_on() {
        let range: Fixed = "10.20.0.0/16".parse().expect("a range");
        let host = range.with_host(Ipv4Addr::new(10, 20, 3, 4));
        assert_eq!(host.to_string(), "10.20.3.4/16");
        assert_eq!(host.subnet(), "10.20.0.0/16");
        assert_eq!(host.alone().to_string(), "10.20.3.4/32");
        assert_eq!(host.alone().subnet(), "10.20.3.4/32");
        assert_eq!(
            "0.0.0.0/0"
                .parse::<Fixed>()
                .expect("every address")
                .subnet(),
            "0.0.0.0/0"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_fixed_address_is_read_back_as_written_and_is_on_the_network_its_mask_says(
            octets in any::<[u8; 4]>(),
            prefix in 0u8..=32,
        ) {
            // A property over every address and prefix length: the text its
            // `Display` writes reads back as the same value (round trip),
            // and the network it is on is the address with its host bits
            // cleared (the oracle: integer mask arithmetic).
            let written = format!("{}/{prefix}", Ipv4Addr::from(octets));
            let fixed: Fixed = written.parse().expect("an address");
            prop_assert_eq!(fixed.to_string(), written.clone());
            prop_assert_eq!(written.parse::<Addressing>(), Ok(Addressing::Fixed(fixed)));
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            let network = Ipv4Addr::from(u32::from_be_bytes(octets) & mask);
            prop_assert_eq!(fixed.subnet(), format!("{network}/{prefix}"));
        }
    }
}

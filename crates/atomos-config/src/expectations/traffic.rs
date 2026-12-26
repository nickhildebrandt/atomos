// SPDX-License-Identifier: Apache-2.0

//! What crossed the wires of a run, classified frame by frame and flow by
//! flow (STD-SEC-59, the owner's "everything leaving a machine is
//! encrypted"; round 14's security scan by default): every frame of the
//! image's cards, captured by QEMU from its first boot to its last round,
//! and of them what the machine itself said.
//!
//! A positive classification, not a search for plaintext: each frame and
//! flow of the machine's own is one of
//!
//! - an **encrypted or authenticated protocol** -- TLS (DNS over TLS, HTTPS,
//!   NTS's key exchange, mutual TLS), SSH, `WireGuard`, NTP carrying NTS's
//!   extension fields -- told by what the machine said, never by its port;
//! - a row of [`Clear::LINK`], the link's own protocols that cannot be
//!   encrypted, each with its reason;
//! - a row of [`Clear::EXEMPT`], the protocols §12 exempts by decision
//!   (Q-183, Q-220), each with its reason -- or, where a row carries a
//!   [`Debt`], until the day it names;
//! - a declared service the operator answers on in its own protocol;
//!
//! and anything else is a finding. Multicast DNS is judged datagram by
//! datagram, each a message of its own, by atomos-mdns's one judgement of
//! what RFC 6762 has sent on a link -- which the reflector holds what it
//! passes on to as well: read whole, or as far as the capture kept it,
//! every name it speaks of the link's own, to its group over IPv4 or IPv6
//! or, from its port, to a peer on a link the machine provides -- never by
//! a bit of its header. A resolver upstream the configuration declares is
//! asked over TLS and nothing else (STD-SEC-59, Q-634): no row lets a
//! question to it pass in the clear. A resolver of the project's own -- a
//! machine of the project that runs a network this one is on -- is asked
//! in the clear until it is offered over TLS (Q-634, M5.132): a debt of its
//! own row, which passes no other address. The two tables are
//! classification data: a row states what a protocol is and why it is not
//! encrypted, the classification names the row of each frame it lets pass
//! in the clear ([`Verdict::Clear`]), and a run keeps the verdicts it came
//! to beside its capture.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_dns::name::Name;
use atomos_mdns::link::{Datagram, Link, Way};

use crate::openings::{MDNS_PORT, REFLECTOR_SEARCH_PORT, SSDP_PORT};
use crate::schema::firewall::{Port, Protocol, parse_port};

/// The claim the classification answers: the run answers it itself, as
/// neither daemon sees the wires.
pub const CLAIM: &str = "traffic:encrypted";

/// How much of each frame QEMU keeps: a datagram of 576 bytes whole -- the
/// least a DHCP client must take (RFC 2131, section 2), so every option of a
/// DHCP message, the resolvers it names among them -- behind Ethernet's
/// header and a VLAN's tag. Enough, too, to tell a TLS record, an SSH
/// banner, a `WireGuard` message and NTS's first extension field apart.
pub const KEPT: usize = 14 + 4 + 576;

/// Multicast DNS's group over IPv4, and its port (RFC 6762, section 3).
const MDNS_GROUP: (Ipv4Addr, u16) = (Ipv4Addr::new(224, 0, 0, 251), MDNS_PORT);

/// Multicast DNS's group over IPv6, of the link's scope (RFC 6762, section
/// 3), where atomos-mdns asks too.
const MDNS_GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);

/// SSDP's group (the `UPnP` Device Architecture 2.0, section 1.1.2).
const SSDP_GROUP: (Ipv4Addr, u16) = (Ipv4Addr::new(239, 255, 255, 250), SSDP_PORT);

/// What one class of protocol is, and why it goes in the clear: the row of
/// a [`Clear`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    /// Its stable name, which the classification's record of a run says.
    pub id: &'static str,
    /// The protocol, as its standard names it.
    pub protocol: &'static str,
    /// Why it is not encrypted.
    pub reason: &'static str,
    /// Where the row is a debt rather than a fact of the protocol: what
    /// ends it, and when it lapses.
    pub debt: Option<Debt>,
}

/// A row that stands until a question is answered and built: the question,
/// the roadmap's row that builds the answer, and the day the row lapses --
/// a run after it is a failure of the row's own test, not a finding of the
/// machine's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Debt {
    /// The question that decides it, where it is asked.
    pub question: &'static str,
    /// The roadmap's row that ends it: `M<milestone>.<item>`.
    pub row: &'static str,
    /// The last day it stands: `YYYY-MM-DD`.
    pub until: &'static str,
}

/// A protocol the machine may say in the clear, by its row: the link's own,
/// which cannot be encrypted ([`Clear::LINK`]), or one §12 exempts by
/// decision ([`Clear::EXEMPT`]). The classification names the one each
/// frame it lets pass in the clear is, so a row is the reason a frame
/// passes, never an exception to the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Clear {
    /// ARP.
    Arp,
    /// DHCP, between its two ports.
    Dhcp,
    /// PPPoE's discovery.
    PppoeDiscovery,
    /// A PPP session's control of its link and its network protocols.
    PppControl,
    /// A PPP session's login.
    PppAuthentication,
    /// ICMP's word about another packet.
    IcmpError,
    /// ICMP's answer to an echo.
    EchoReply,
    /// Multicast DNS to its group.
    Mdns,
    /// Multicast DNS by unicast, from its port to a peer on a link the
    /// machine provides.
    MdnsUnicast,
    /// SSDP, the reflector's: to its group, and to a device on a link the
    /// machine provides -- an answer to its search, or a search of the
    /// reflector's asked of it.
    Ssdp,
    /// IGMP's word of the link-local groups a machine listens to.
    Igmp,
    /// An access point's word to the link's switches that a station joined
    /// it, in the station's name: never the machine's own.
    Layer2Update,
    /// DNS answered by the machine's resolver.
    DnsServed,
    /// DNS asked of a resolver a joined network names, by DHCP or by its
    /// provider: a debt ([`Debt`]).
    DnsJoined,
    /// DNS asked of a resolver of the project's own, which the
    /// configuration names: a debt ([`Debt`]).
    DnsProject,
    /// NTP answered without NTS.
    NtpServed,
}

impl Clear {
    /// The link's own protocols, which cannot be encrypted: each is how a
    /// machine finds its neighbours, gets an address or a session, or is
    /// told a packet of its could not be delivered.
    pub const LINK: [Self; 12] = [
        Self::Arp,
        Self::Dhcp,
        Self::PppoeDiscovery,
        Self::PppControl,
        Self::PppAuthentication,
        Self::IcmpError,
        Self::EchoReply,
        Self::Mdns,
        Self::MdnsUnicast,
        Self::Ssdp,
        Self::Igmp,
        Self::Layer2Update,
    ];

    /// The protocols §12 exempts by decision (Q-183, Q-220: "exempt by
    /// protocol: DHCP, DNS with DNSSEC, NTP with NTS"), as a machine
    /// answers them where an opening names their port, or asks them of the
    /// network it joins.
    pub const EXEMPT: [Self; 4] = [
        Self::DnsServed,
        Self::DnsJoined,
        Self::DnsProject,
        Self::NtpServed,
    ];

    /// Its row.
    #[must_use]
    pub const fn row(self) -> Row {
        match self {
            Self::Arp => Row {
                id: "arp",
                protocol: "ARP (RFC 826)",
                reason: "how a machine finds the hardware address of an IPv4 neighbour: below \
                         IP, before any key could be agreed",
                debt: None,
            },
            Self::Dhcp => Row {
                id: "dhcp",
                protocol: "DHCP (RFC 2131)",
                reason: "how a machine without an address gets one: there is no address yet to \
                         agree a key from",
                debt: None,
            },
            Self::PppoeDiscovery => Row {
                id: "pppoe-discovery",
                protocol: "PPPoE discovery (RFC 2516)",
                reason: "how a machine finds its provider's access concentrator and opens a \
                         session, before PPP exists",
                debt: None,
            },
            Self::PppControl => Row {
                id: "ppp-control",
                protocol: "PPP link and network control (LCP, IPCP, IPv6CP, CCP; RFC 1661, RFC \
                           1332, RFC 5072, RFC 1962)",
                reason: "the session's own negotiation of its link, its address and what it may \
                         compress, in the provider's protocol, carried only to its access \
                         concentrator",
                debt: None,
            },
            Self::PppAuthentication => Row {
                id: "ppp-authentication",
                protocol: "PPP authentication (PAP, CHAP; RFC 1334, RFC 1994)",
                reason: "the provider's own login, in the protocol the provider dictates, \
                         carried only to its access concentrator on the line",
                debt: None,
            },
            Self::IcmpError => Row {
                id: "icmp-error",
                protocol: "ICMP error messages (RFC 792: unreachable, time exceeded, parameter \
                           problem)",
                reason: "a router's or a host's word about another packet, carrying that \
                         packet's header, which path MTU discovery and every error a client \
                         sees depend on",
                debt: None,
            },
            Self::EchoReply => Row {
                id: "echo-reply",
                protocol: "ICMP echo reply (RFC 792)",
                reason: "the answer to an echo the firewall lets in (Q-255), carrying back the \
                         asker's own bytes",
                debt: None,
            },
            Self::Mdns => MDNS,
            Self::MdnsUnicast => MDNS_UNICAST,
            Self::Ssdp => SSDP,
            Self::Igmp => Row {
                id: "igmp",
                protocol: "IGMP membership reports (RFC 3376, RFC 2236), to a group of \
                           224.0.0.0/24",
                reason: "how a machine tells the link's switches which link-local groups it \
                         listens to -- multicast DNS's among them -- sent with a time to live \
                         of one and never routed",
                debt: None,
            },
            Self::Layer2Update => Row {
                id: "layer2-update",
                protocol: "the layer 2 update: an IEEE 802.2 XID frame of six bytes, null, \
                           to the broadcast address, with a station's address as its \
                           source -- the practice of IEEE 802.11F, withdrawn in 2006, as \
                           Linux's mac80211 sends it (ieee80211_send_layer2_update)",
                reason: "the access point of a WLAN says it in a station's name the moment \
                         it lets the station in, so that the link's switches learn where \
                         it is; the machine never sends it, and it carries nothing but \
                         the address every frame of the station shows",
                debt: None,
            },
            Self::DnsServed => Row {
                id: "dns-served",
                protocol: "DNS (RFC 1035), answered on a port an opening of the resolver names",
                reason: "the resolver a client is handed by DHCP, every answer validated by \
                         DNSSEC before it is passed on (§12, Q-183)",
                debt: None,
            },
            Self::DnsJoined => DNS_JOINED,
            Self::DnsProject => DNS_PROJECT,
            Self::NtpServed => Row {
                id: "ntp-served",
                protocol: "NTP (RFC 5905), answered on a port an opening of the clock names",
                reason: "a client that asks the time without NTS is answered the time alone; \
                         the machine's own clock is never set by it (§12, Q-263)",
                debt: None,
            },
        }
    }
}

/// The row of DNS asked of a joined network's resolver: a debt
/// ([`Clear::DnsJoined`]).
const DNS_JOINED: Row = Row {
    id: "dns-joined",
    protocol: "DNS (RFC 1035), asked of a resolver the capture shows DHCP (option \
               6) or the provider's IPCP (options 129 and 131) naming",
    reason: "a machine running no resolver of its own asks the one the network it \
             joins hands it (Q-053), which usually speaks no TLS; the owner's answer \
             asks it over TLS where it offers that, by DNR, then DDR, and plain only \
             with a finding, once that is built",
    debt: Some(Debt {
        question: "the owner's answer of 2026-12-22 to item 11.8 (archreview-r18 \
                   R18-13): a resolver handed by DHCP or PPPoE asked by DNR, then \
                   DDR, then plain with a finding",
        row: "M3.196",
        until: "2027-01-31",
    }),
};

/// The row of DNS asked of a resolver of the project's own: a debt
/// ([`Clear::DnsProject`]).
const DNS_PROJECT: Row = Row {
    id: "dns-project",
    protocol: "DNS (RFC 1035), asked of a resolver the configuration names that is \
               the address of a machine of the same project running a network the \
               two share (`networks.named_by`)",
    reason: "the project's router answers its clients, and the project's names to \
             the machines that run a resolver of their own, on port 53 alone until \
             it offers DNS over TLS with the project's authority (Q-634); no \
             warning of the configuration says so yet, which the owner's answer to \
             item 11.8 asks of a resolver asked in the clear",
    debt: Some(Debt {
        question: "Q-634, the owner of 2026-12-20: DNS over TLS from a client to the \
                   router, with the project's authority, before 1.0 and on by default",
        row: "M5.132",
        until: "2027-01-15",
    }),
};

/// Multicast DNS's row, to its group ([`Clear::Mdns`]).
const MDNS: Row = Row {
    id: "mdns",
    protocol: "Multicast DNS (RFC 6762), to 224.0.0.251 or ff02::fb, port 5353: a \
               whole message -- or as much as the capture kept -- of a standard \
               query's operation and no error (section 18), every name it asks \
               of or answers for within the link's zones (local., the link-local \
               reverse zones, the reverse names of the machine's own addresses and \
               of the links it provides; sections 3 and 4); a query from any \
               port (section 5.1), a response from 5353 alone, of the identifier \
               nought and no question (sections 6 and 18.1)",
    reason: "discovery of the link's own devices, link-local and never routed",
    debt: None,
};

/// Multicast DNS's row by unicast ([`Clear::MdnsUnicast`]).
const MDNS_UNICAST: Row = Row {
    id: "mdns-unicast",
    protocol: "Multicast DNS (RFC 6762) by unicast, from port 5353 to a peer on a \
               link the machine provides, the same message as to the group: a \
               response to a question that asked for one (section 5.4) or came \
               from another port (section 6.7), and a query to a host's port 5353 \
               (section 5.5)",
    reason: "discovery of the link's own devices, answered to the device that \
             asked, or asked of one host alone where a network keeps its clients \
             apart (decision 0284); never routed",
    debt: None,
};

/// SSDP's row: the reflector's discovery ([`Clear::Ssdp`]).
const SSDP: Row = Row {
    id: "ssdp",
    protocol: "SSDP (UPnP Device Architecture 2.0), to 239.255.255.250:1900, and \
                   to a device on a link the machine provides: an answer to its \
                   search, a search of the reflector's asked of it",
    reason: "discovery of the link's own devices, which the reflector passes on one \
                 way between the networks a router provides and which has no \
                 encrypted form (Q-492, decision 0284)",
    debt: None,
};

/// What one frame or conversation of the machine's own is, as the
/// classification reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// An encrypted or authenticated protocol, told by its bytes and named:
    /// TLS, SSH, `WireGuard`, NTP with NTS.
    Encrypted(&'static str),
    /// A protocol that goes in the clear by its row.
    Clear(Clear),
    /// What the configuration declares: the operator's own service in its
    /// own protocol.
    Declared,
    /// None of these: why, in a line.
    Finding(String),
}

impl Verdict {
    /// The finding it is, where it is one.
    #[must_use]
    pub fn finding(&self) -> Option<&str> {
        match self {
            Self::Finding(why) => Some(why),
            _ => None,
        }
    }
}

impl std::fmt::Display for Verdict {
    /// The verdict in a line of the run's record: `encrypted TLS`, `clear
    /// arp`, `declared`, or the finding.
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Encrypted(name) => write!(out, "encrypted {name}"),
            Self::Clear(clear) => write!(out, "clear {}", clear.row().id),
            Self::Declared => out.write_str("declared"),
            Self::Finding(why) => write!(out, "finding: {why}"),
        }
    }
}

/// The protocol a machine answers in on a port it opens, by what the
/// opening is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Speaks {
    /// SSH: its own access, the backup's endpoint.
    Ssh,
    /// TLS: NTS's key exchange, the receiver of pushed versions, a pair's
    /// DHCP failover.
    Tls,
    /// The resolver it serves ([`Clear::DnsServed`]).
    Dns,
    /// The clock it serves: NTS where the client asks it so, else
    /// [`Clear::NtpServed`].
    Ntp,
    /// The addresses it hands out ([`Clear::Dhcp`]).
    Dhcp,
    /// A `WireGuard` access or link.
    WireGuard,
    /// A service of the operator's own, in its own protocol: declared, and
    /// warned of where the internet reaches it (Q-200).
    Service,
    /// The reflector's multicast DNS and SSDP ([`Clear::Mdns`],
    /// [`Clear::MdnsUnicast`], [`Clear::Ssdp`]): to their groups, and to a
    /// device on a link it provides.
    Discovery,
}

impl Speaks {
    /// The word the claim's line says it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Tls => "tls",
            Self::Dns => "dns",
            Self::Ntp => "ntp",
            Self::Dhcp => "dhcp",
            Self::WireGuard => "wireguard",
            Self::Service => "service",
            Self::Discovery => "discovery",
        }
    }

    /// The protocol an opening of `of` over `protocol` answers in: another
    /// member of a cluster's ports by TLS -- the API server, etcd's two,
    /// the kubelet -- and its pods' tunnel by `WireGuard` (decision 0148).
    #[must_use]
    pub const fn of(of: &crate::openings::Of, protocol: Protocol) -> Self {
        use crate::openings::Of;
        match of {
            Of::Resolver | Of::ResolverOverTcp => Self::Dns,
            Of::Dhcp => Self::Dhcp,
            Of::Clock => Self::Ntp,
            Of::ClockKeys | Of::Receiver | Of::Failover(_) => Self::Tls,
            Of::Ssh | Of::Backup(_) => Self::Ssh,
            Of::WireGuard(_) | Of::Link(_) => Self::WireGuard,
            Of::Service(_) => Self::Service,
            Of::Reflector => Self::Discovery,
            Of::Cluster(_) => match protocol {
                Protocol::Tcp => Self::Tls,
                Protocol::Udp => Self::WireGuard,
            },
        }
    }
}

impl std::str::FromStr for Speaks {
    type Err = Error;

    /// The protocol `word` names, as [`Speaks::word`] says it.
    fn from_str(word: &str) -> Result<Self, Self::Err> {
        [
            Self::Ssh,
            Self::Tls,
            Self::Dns,
            Self::Ntp,
            Self::Dhcp,
            Self::WireGuard,
            Self::Service,
            Self::Discovery,
        ]
        .into_iter()
        .find(|speaks| speaks.word() == word)
        .ok_or_else(|| Error::Declared(format!("{word:?} is no protocol")))
    }
}

/// How the machine asks for names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamesAsked {
    /// Its own resolver asks the upstreams over TLS (RFC 7858): a question
    /// of its own in the clear is a finding, to a resolver it declares as to
    /// any other.
    OverTls,
    /// It runs no resolver and asks one a network it joins names
    /// ([`Clear::DnsJoined`]): a question to any other is a finding.
    OfTheNetwork,
}

impl NamesAsked {
    /// The word the claim's line says it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::OverTls => "over-tls",
            Self::OfTheNetwork => "of-the-network",
        }
    }
}

impl std::str::FromStr for NamesAsked {
    type Err = Error;

    /// The way `word` names, as [`NamesAsked::word`] says it.
    fn from_str(word: &str) -> Result<Self, Self::Err> {
        [Self::OverTls, Self::OfTheNetwork]
            .into_iter()
            .find(|asked| asked.word() == word)
            .ok_or_else(|| Error::Declared(format!("{word:?} is no way of asking")))
    }
}

/// What the configuration declares of the machine's traffic: what it
/// answers on each port it opens, how it asks for names, the links it
/// provides, and the resolvers of its project it asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// Each port the machine answers on, and the protocol it answers in.
    pub answers: Vec<(Port, Speaks)>,
    /// How it asks for names.
    pub names: NamesAsked,
    /// The links it provides: its own address on each network it is the
    /// provider of, with the network's prefix. A network it is a client
    /// of, or whose address it takes by DHCP or a session, is none -- the
    /// reflector's discovery reaches no further than these (decision 0284).
    pub provides: Vec<(Ipv4Addr, u8)>,
    /// The resolvers of the project's own it asks, as the configuration
    /// names them: each the address of a machine of the project that runs a
    /// network this one is on, there ([`Clear::DnsProject`]).
    pub project_resolvers: Vec<Ipv4Addr>,
    /// The zones of the project's names, where it runs a resolver of its own
    /// ([`NamesAsked::OverTls`]): the names it asks the project's resolvers
    /// for, and no other. A machine that runs none asks them every name.
    pub project_zones: Vec<String>,
}

impl Declared {
    /// The declaration as the claim's line says it, one field: the answers
    /// as `tcp/22=ssh,udp/53=dns`, a semicolon, the way names are asked, a
    /// semicolon, the links provided as `192.168.10.1/24`, a semicolon, the
    /// project's resolvers as `192.168.46.1`, a semicolon, and the project's
    /// zones as `office.example.com` -- each list `-` for none:
    /// `tcp/22=ssh;over-tls;-;-;-`.
    #[must_use]
    pub fn written(&self) -> String {
        let answers = listed(
            self.answers
                .iter()
                .map(|(port, speaks)| format!("{}={}", port.written(), speaks.word())),
        );
        let provides = listed(
            self.provides
                .iter()
                .map(|(address, prefix)| format!("{address}/{prefix}")),
        );
        let resolvers = listed(self.project_resolvers.iter().map(Ipv4Addr::to_string));
        let zones = listed(self.project_zones.iter().cloned());
        format!(
            "{answers};{};{provides};{resolvers};{zones}",
            self.names.word()
        )
    }

    /// The declaration as [`Declared::written`] says it, read back.
    ///
    /// # Errors
    ///
    /// [`Error::Declared`]: a port, a protocol, a way of asking, a link, a
    /// resolver or a zone that is none of those written, or not five
    /// fields.
    pub fn read(text: &str) -> Result<Self, Error> {
        let (answers, rest) = text
            .split_once(';')
            .ok_or_else(|| Error::Declared(format!("{text:?} says no way of asking")))?;
        let (names, rest) = rest
            .split_once(';')
            .ok_or_else(|| Error::Declared(format!("{text:?} says no links provided")))?;
        let (provides, rest) = rest
            .split_once(';')
            .ok_or_else(|| Error::Declared(format!("{text:?} says no resolvers of the project")))?;
        let (resolvers, zones) = rest
            .split_once(';')
            .filter(|(_, zones)| !zones.contains(';'))
            .ok_or_else(|| Error::Declared(format!("{text:?} is not five fields")))?;
        let names: NamesAsked = names.parse()?;
        let mut out = Vec::new();
        if answers != "-" {
            for entry in answers.split(',') {
                let (port, speaks) = entry
                    .split_once('=')
                    .ok_or_else(|| Error::Declared(format!("{entry:?} says no protocol")))?;
                let speaks: Speaks = speaks.parse()?;
                let port = parse_port(port)
                    .ok_or_else(|| Error::Declared(format!("{port:?} is no port")))?;
                out.push((port, speaks));
            }
        }
        let mut links = Vec::new();
        if provides != "-" {
            for link in provides.split(',') {
                links.push(
                    link.split_once('/')
                        .and_then(|(address, prefix)| {
                            let prefix =
                                prefix.parse::<u8>().ok().filter(|prefix| *prefix <= 32)?;
                            Some((address.parse::<Ipv4Addr>().ok()?, prefix))
                        })
                        // Only as written: `/+24` or `/024` is no link of
                        // the form, though a number reads it.
                        .filter(|(address, prefix)| format!("{address}/{prefix}") == link)
                        .ok_or_else(|| Error::Declared(format!("{link:?} is no link")))?,
                );
            }
        }
        let mut project_resolvers = Vec::new();
        if resolvers != "-" {
            for resolver in resolvers.split(',') {
                // Four decimal octets alone: the standard library refuses
                // a leading zero, a sign and every shorter form.
                project_resolvers.push(
                    resolver
                        .parse::<Ipv4Addr>()
                        .map_err(|_| Error::Declared(format!("{resolver:?} is no resolver")))?,
                );
            }
        }
        let mut project_zones = Vec::new();
        if zones != "-" {
            for zone in zones.split(',') {
                // A name as DNS writes one, and never the root, which holds
                // every name.
                zone.parse::<Name>()
                    .ok()
                    .filter(|name| !name.is_root())
                    .ok_or_else(|| Error::Declared(format!("{zone:?} is no zone")))?;
                project_zones.push(zone.to_owned());
            }
        }
        Ok(Self {
            answers: out,
            names,
            provides: links,
            project_resolvers,
            project_zones,
        })
    }
}

/// `items` joined by commas, as a field of the declaration says a list:
/// `-` for none.
fn listed(items: impl Iterator<Item = String>) -> String {
    let items: Vec<String> = items.collect();
    if items.is_empty() {
        "-".to_owned()
    } else {
        items.join(",")
    }
}

/// A card's hardware address, as QEMU and the plan write one:
/// `52:54:00:a0:00:00`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Card(pub [u8; 6]);

impl std::str::FromStr for Card {
    type Err = Error;

    /// Six hexadecimal pairs, colons between them.
    fn from_str(written: &str) -> Result<Self, Self::Err> {
        let octets: Vec<u8> = written
            .split(':')
            .map(|pair| {
                if pair.len() == 2 {
                    u8::from_str_radix(pair, 16).ok()
                } else {
                    None
                }
            })
            .collect::<Option<_>>()
            .ok_or_else(|| Error::Hardware(written.to_owned()))?;
        octets
            .try_into()
            .map(Self)
            .map_err(|_| Error::Hardware(written.to_owned()))
    }
}

/// What reading a capture, or the claim's line, can fail with.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Shorter than pcap's header.
    #[error("a capture shorter than its header")]
    Short,
    /// Not pcap's magic number.
    #[error("not a pcap capture")]
    NotPcap,
    /// A link type other than Ethernet's.
    #[error("a capture of something other than Ethernet")]
    NotEthernet,
    /// A hardware address that is not six hexadecimal pairs.
    #[error("{0:?} is no hardware address")]
    Hardware(String),
    /// The claim's line, unread.
    #[error("the claim's declaration: {0}")]
    Declared(String),
    /// The capture of one card, unread.
    #[error("the capture of the card {card}")]
    Of {
        /// The card's hardware address, as the plan writes it.
        card: String,
        /// Why its capture is unread.
        #[source]
        why: Box<Error>,
    },
}

/// What a run's captures came to, against the image's claims: the record of
/// every verdict, a line each, which the run keeps beside its captures, and
/// the findings among them.
#[derive(Debug, PartialEq, Eq)]
pub struct Answered {
    /// Every verdict, a line each, as [`Verdict`] says it.
    pub record: String,
    /// The findings among them: the claim holds where there is none.
    pub findings: Vec<String>,
}

/// What the captures of a machine's cards -- each card's hardware address,
/// as the plan writes it, with its capture in pcap's format -- come to,
/// against what the image's claims, in the format the daemon reads them
/// ([`super::wire::write`]), declare of its traffic.
///
/// A card on whose capture the machine said nothing is a finding of its
/// own: every wire carries a network the machine joins, so the address
/// judged there was not the machine's.
///
/// # Errors
///
/// A card's address or its capture unread ([`Error::Of`]), or claims that
/// declare nothing of the machine's traffic ([`declared_in`]).
pub fn answered(cards: &[(&str, Vec<u8>)], claims: &str) -> Result<Answered, Error> {
    let mut machine = Vec::with_capacity(cards.len());
    let mut captured = Capture::default();
    let mut silent = Vec::new();
    for (card, capture) in cards {
        let of = |why| Error::Of {
            card: (*card).to_owned(),
            why: Box::new(why),
        };
        let address = card.parse::<Card>().map_err(of)?;
        let read = read(capture).map_err(of)?;
        // The machine joins every network a wire carries and speaks there:
        // NetworkManager announces every IPv4 address it sets (RFC 5227,
        // section 2.3), and a DHCP client or PPPoE's discovery asks first
        // where none is fixed. A wire on which the address judged said
        // nothing judged somebody else's.
        if !read
            .frames
            .iter()
            .any(|frame| Card(frame.from_card) == address)
        {
            silent.push(Verdict::Finding(format!(
                "the card {card} said nothing on its wire: none of the machine's frames \
                 there was judged"
            )));
        }
        machine.push(address);
        captured.extend(read);
    }
    let mut verdicts = silent;
    verdicts.extend(classified(&captured, &machine, &declared_in(claims)?));
    let record = verdicts.iter().fold(String::new(), |mut out, verdict| {
        let _ = writeln!(out, "{verdict}");
        out
    });
    Ok(Answered {
        record,
        findings: verdicts
            .iter()
            .filter_map(Verdict::finding)
            .map(str::to_owned)
            .collect(),
    })
}

/// What the image's claim of its wires, among `claims` in the format the
/// daemon reads them, declares of its traffic: its line's field after the
/// kind, `wires-encrypted`.
///
/// # Errors
///
/// [`Error::Declared`]: no line of [`CLAIM`], one of another kind, or a
/// declaration unread.
pub fn declared_in(claims: &str) -> Result<Declared, Error> {
    let line = claims
        .lines()
        .find(|line| line.split('\t').next() == Some(CLAIM))
        .ok_or_else(|| Error::Declared("the image claims nothing of its wires".to_owned()))?;
    match line.split('\t').collect::<Vec<_>>().as_slice() {
        [_, _, _, "wires-encrypted", declared] => Declared::read(declared),
        _ => Err(Error::Declared(format!(
            "the image's claim of its wires is not one this program reads: {line}"
        ))),
    }
}

/// What a capture holds of use: each frame read as far as the
/// classification needs, and the address each card says it has.
#[derive(Debug, Default)]
pub struct Capture {
    frames: Vec<Frame>,
    /// Each card's address, as ARP's sender says it: what a machine answers
    /// who has, and asks with.
    claimed: Vec<([u8; 6], Ipv4Addr)>,
    /// Each resolver a network named, with the card that named it: a DHCP
    /// server's reply, or a provider's IPCP agreeing to it.
    named: Vec<([u8; 6], Ipv4Addr)>,
    /// Each IPv4 packet whose header was read and whose transport was not
    /// -- shorter than its header says it carries --, by the card that sent
    /// it and where it went: what the classification passes over, and
    /// [`sent`] counts.
    unread: Vec<([u8; 6], Ipv4Addr)>,
}

/// One frame, as far as it is read.
#[derive(Debug, Clone, PartialEq)]
struct Frame {
    /// When it crossed, in seconds since 1970: the same clock for every
    /// card's capture, which a routed flow is told apart by.
    at: f64,
    /// The hardware address it came from.
    from_card: [u8; 6],
    /// The hardware address it went to.
    to_card: [u8; 6],
    /// The VLAN it is tagged with, where it is (IEEE 802.1Q's VID).
    vlan: Option<u16>,
    /// Where its record begins in its capture's file: the order QEMU wrote
    /// it in, which a run's moments are told apart by without a clock.
    at_byte: usize,
    /// What it carries.
    carries: Carries,
}

/// What a frame carries.
#[derive(Debug, Clone, PartialEq)]
enum Carries {
    /// An IPv4 packet, plain, tagged or in a PPPoE session.
    Ip(Packet),
    /// An IPv6 packet, plain or tagged.
    Ip6(Packet6),
    /// Something below IP.
    Below(Below),
}

/// What a frame carries below IP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Below {
    /// ARP.
    Arp,
    /// PPPoE's discovery.
    PppoeDiscovery,
    /// A PPP session's own protocol, by its number: anything but IPv4.
    Ppp(u16),
    /// The layer 2 update an access point sends in a station's name.
    Layer2Update,
    /// A frame of a kind the classification reads -- a VLAN's tag, ARP,
    /// IPv4, IPv6, a PPPoE session -- that holds none, by its `EtherType`.
    Unread(u16),
    /// Anything else, by its `EtherType`.
    Other(u16),
}

/// An IPv4 packet, read as far as the classification needs.
#[derive(Debug, Clone, PartialEq)]
struct Packet {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    /// Whether it crossed in a PPPoE session, whose address its source's is.
    in_session: bool,
    /// Its identification, which the fragments of one datagram share, and
    /// whether more fragments follow it (RFC 791, section 3.1).
    fragmented: (u16, bool),
    transport: Transport,
}

/// An IPv6 packet, read as far as the classification needs: where it goes,
/// and what follows its fixed header.
#[derive(Debug, Clone, PartialEq)]
struct Packet6 {
    destination: Ipv6Addr,
    next: Next,
}

/// What follows an IPv6 packet's fixed header.
#[derive(Debug, Clone, PartialEq)]
enum Next {
    /// A UDP datagram, from and to its ports.
    Udp { ports: (u16, u16), said: Said },
    /// Anything else, by its next header's number -- an extension header's
    /// among them.
    Other(u8),
}

/// What an IPv4 packet carries.
#[derive(Debug, Clone, PartialEq)]
enum Transport {
    /// TCP or UDP.
    Ports(Segment),
    /// ICMP, by its type, and the identifier of an echo (RFC 792), which
    /// translation keeps where it is free.
    Icmp { kind: u8, id: u16 },
    /// A fragment of a datagram but its first: what its first fragment's
    /// header begins goes on in it (RFC 791, section 3.2).
    Fragment,
    /// Another IP protocol, by its number.
    Other(u8),
}

/// A TCP segment or a UDP datagram.
#[derive(Debug, Clone, PartialEq)]
struct Segment {
    protocol: Protocol,
    ports: (u16, u16),
    /// Whether it opens a TCP conversation: SYN without ACK.
    opens: bool,
    /// Whether it takes one: SYN with ACK, a listener's answer to a SYN
    /// (RFC 9293 section 3.5).
    accepts: bool,
    said: Said,
}

/// What a segment carries: its first bytes, as many as were kept, how many
/// its packet carried, and whether those bytes are all of it -- not where
/// the capture kept less of its frame than crossed the wire, where it is
/// the first fragment of a datagram that goes on in others, or where its
/// header says more than its frame holds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Said {
    bytes: Vec<u8>,
    length: usize,
    complete: bool,
}

impl Capture {
    /// `other`'s frames after this one's: the captures of a machine's
    /// several cards, read one by one, as one.
    pub fn extend(&mut self, other: Self) {
        self.frames.extend(other.frames);
        self.claimed.extend(other.claimed);
        self.named.extend(other.named);
        self.unread.extend(other.unread);
    }

    /// The PPP protocol of every frame a PPPoE session carried, by the card
    /// it came from, in the order they crossed: IPv4's, `0x0021`, for a
    /// packet of IP, and every other by its number (RFC 1661 section 2) --
    /// what a line came to, read from the wire rather than from either end.
    #[must_use]
    pub fn in_sessions(&self) -> Vec<([u8; 6], u16)> {
        self.frames
            .iter()
            .filter_map(|frame| match &frame.carries {
                Carries::Ip(packet) if packet.in_session => Some((frame.from_card, 0x0021)),
                Carries::Below(Below::Ppp(protocol)) => Some((frame.from_card, *protocol)),
                // IPv6 is read off Ethernet alone, never inside a session.
                Carries::Ip(_) | Carries::Ip6(_) | Carries::Below(_) => None,
            })
            .collect()
    }
}

/// The frames of a capture in pcap's format.
///
/// # Errors
///
/// A capture that is not pcap's: its first four bytes, or its link type.
pub fn read(capture: &[u8]) -> Result<Capture, Error> {
    let mut into = Capture::default();
    let header = capture.get(..24).ok_or(Error::Short)?;
    let little = match header[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => true,
        [0xa1, 0xb2, 0xc3, 0xd4] => false,
        _ => return Err(Error::NotPcap),
    };
    let word = |bytes: &[u8]| {
        let bytes: [u8; 4] = bytes.try_into().unwrap_or_default();
        if little {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        }
    };
    if word(&header[20..24]) != 1 {
        return Err(Error::NotEthernet);
    }
    let mut at_byte = 24;
    while let Some(record) = capture.get(at_byte..at_byte + 16) {
        let (seconds, micros, kept, crossed) = (
            f64::from(word(&record[..4])),
            f64::from(word(&record[4..8])),
            word(&record[8..12]) as usize,
            word(&record[12..16]) as usize,
        );
        let Some(bytes) = capture.get(at_byte + 16..at_byte + 16 + kept) else {
            break;
        };
        // A record's kept bytes and the frame's own length (pcap's
        // `incl_len` and `orig_len`): fewer kept, the capture cut it.
        let cut = kept < crossed;
        if let Some(frame) = frame((seconds + micros / 1e6, at_byte), (bytes, cut), &mut into) {
            into.frames.push(frame);
        }
        at_byte += 16 + kept;
    }
    Ok(into)
}

/// A big-endian word of `bytes` at `at`.
fn word16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

/// One Ethernet frame, crossed `at`, its record at `at_byte` of its file,
/// read -- `cut` where the capture kept less of it than crossed; an ARP
/// frame's sender noted in `into`, and the resolvers a DHCP reply or an
/// IPCP agreement names. A frame too short for its addresses and its
/// `EtherType` is none.
fn frame(
    (at, at_byte): (f64, usize),
    (bytes, cut): (&[u8], bool),
    into: &mut Capture,
) -> Option<Frame> {
    let to_card: [u8; 6] = bytes.get(..6)?.try_into().ok()?;
    let from_card: [u8; 6] = bytes.get(6..12)?.try_into().ok()?;
    let kind = word16(bytes, 12)?;
    // A VLAN's tag: the frame is read behind it ([`carried`]).
    let vlan = if kind == 0x8100 {
        word16(bytes, 14).map(|tag| tag & 0x0fff)
    } else {
        None
    };
    let carries = carried(kind, (bytes, cut), from_card, into)
        .unwrap_or_else(|unread| Carries::Below(Below::Unread(unread)));
    Some(Frame {
        at,
        from_card,
        to_card,
        vlan,
        at_byte,
        carries,
    })
}

/// What a frame of `kind` from `from_card` carries, its `bytes` -- `cut`
/// where the capture kept less of it than crossed -- read behind a VLAN's
/// tag where it has one; `Err` naming the `EtherType` of a frame that holds
/// no packet of it the classification reads.
fn carried(
    kind: u16,
    (bytes, cut): (&[u8], bool),
    from_card: [u8; 6],
    into: &mut Capture,
) -> Result<Carries, u16> {
    let (kind, at_payload) = if kind == 0x8100 {
        (word16(bytes, 16).ok_or(kind)?, 18)
    } else {
        (kind, 14)
    };
    let payload = bytes.get(at_payload..).unwrap_or_default();
    Ok(match kind {
        0x0806 => {
            let card = payload
                .get(8..14)
                .and_then(|card| <[u8; 6]>::try_from(card).ok());
            let address = payload
                .get(14..18)
                .and_then(|address| <[u8; 4]>::try_from(address).ok());
            let (card, address) = card.zip(address).ok_or(kind)?;
            into.claimed.push((card, address.into()));
            Carries::Below(Below::Arp)
        }
        0x8863 => Carries::Below(Below::PppoeDiscovery),
        0x8864 => {
            let inside = payload.get(8..).unwrap_or_default();
            match word16(payload, 6).ok_or(kind)? {
                0x0021 => {
                    Carries::Ip(read_or_noted(inside, (true, cut, from_card), into).ok_or(kind)?)
                }
                ppp => {
                    if ppp == 0x8021 {
                        let named = handed_by_ipcp(inside);
                        into.named.extend(named.map(|address| (from_card, address)));
                    }
                    Carries::Below(Below::Ppp(ppp))
                }
            }
        }
        0x0800 => {
            let packet = read_or_noted(payload, (false, cut, from_card), into).ok_or(kind)?;
            let named = handed_by_dhcp(&packet);
            into.named.extend(named.map(|address| (from_card, address)));
            Carries::Ip(packet)
        }
        0x86dd => Carries::Ip6(packet6(payload, cut).ok_or(kind)?),
        LAYER2_UPDATE_LENGTH
            if bytes.get(..6) == Some(&[0xff; 6][..])
                && payload.get(..6) == Some(&LAYER2_UPDATE[..]) =>
        {
            Carries::Below(Below::Layer2Update)
        }
        other => Carries::Below(Below::Other(other)),
    })
}

/// The length an IEEE 802.3 frame of the layer 2 update says in place of
/// an `EtherType`: its LLC header and its XID information, six bytes.
const LAYER2_UPDATE_LENGTH: u16 = 6;

/// The layer 2 update's six bytes (IEEE 802.11F; Linux's
/// `ieee80211_send_layer2_update`): LLC's null DSAP, SSAP 1 as a response,
/// XID's control with the final bit set (0xaf), and XID's information --
/// the IEEE 802.2 format (0x81), type 1 LLC (0x01) and a receive window of
/// none.
const LAYER2_UPDATE: [u8; 6] = [0x00, 0x01, 0xaf, 0x81, 0x01, 0x00];

/// The IPv4 packet `ip` ([`packet`]), of a frame the capture `cut` or kept
/// whole, crossed in a PPPoE session or not, sent by the card `from_card`:
/// where its header alone can be read, where it went is noted in `into` as
/// that card's.
fn read_or_noted(
    ip: &[u8],
    (in_session, cut, from_card): (bool, bool, [u8; 6]),
    into: &mut Capture,
) -> Option<Packet> {
    let read = packet(ip, in_session, cut);
    if read.is_none()
        && ip.first().is_some_and(|first| first >> 4 == 4)
        && let Some(to) = ip.get(16..20).and_then(|to| <[u8; 4]>::try_from(to).ok())
    {
        into.unread.push((from_card, Ipv4Addr::from(to)));
    }
    read
}

/// One IPv4 packet, of a frame the capture `cut` or kept whole: its
/// header's length, total length, identification, flags and fragment
/// offset, protocol and addresses (RFC 791, section 3.1), and what it
/// carries.
fn packet(ip: &[u8], in_session: bool, cut: bool) -> Option<Packet> {
    if ip.first()? >> 4 != 4 {
        return None;
    }
    let header = usize::from(ip.first()? & 0x0f) * 4;
    let total = usize::from(word16(ip, 2)?);
    let (identification, fragment) = (word16(ip, 4)?, word16(ip, 6)?);
    // More fragments: the flags' third bit; the offset, thirteen bits.
    let (more, offset) = (fragment & 0x2000 != 0, fragment & 0x1fff);
    let addresses: [u8; 8] = ip.get(12..20)?.try_into().ok()?;
    let segment = ip.get(header..)?;
    let transport = match ip.get(9)? {
        _ if offset != 0 => Transport::Fragment,
        1 => Transport::Icmp {
            kind: *segment.first()?,
            id: word16(segment, 4).unwrap_or_default(),
        },
        protocol @ (6 | 17) => {
            let ports = (word16(segment, 0)?, word16(segment, 2)?);
            let (protocol, (opens, accepts), after) = if *protocol == 6 {
                let flags = segment.get(13)?;
                let (syn, ack) = (flags & 0x02 != 0, flags & 0x10 != 0);
                (
                    Protocol::Tcp,
                    (syn && !ack, syn && ack),
                    usize::from(segment.get(12)? >> 4) * 4,
                )
            } else {
                (Protocol::Udp, (false, false), 8)
            };
            let length = total.checked_sub(header + after)?;
            let bytes = segment.get(after..).unwrap_or_default();
            let bytes = &bytes[..bytes.len().min(length)];
            Transport::Ports(Segment {
                protocol,
                ports,
                opens,
                accepts,
                said: Said {
                    bytes: bytes.to_vec(),
                    length,
                    complete: !cut && !more && bytes.len() == length,
                },
            })
        }
        other => Transport::Other(*other),
    };
    Some(Packet {
        source: Ipv4Addr::new(addresses[0], addresses[1], addresses[2], addresses[3]),
        destination: Ipv4Addr::new(addresses[4], addresses[5], addresses[6], addresses[7]),
        in_session,
        fragmented: (identification, more),
        transport,
    })
}

/// A port of a machine's that took a connection of the prober's, as a
/// capture of its card shows it (decision 0277 §9): where the frame that
/// says so lies in the capture's file -- which tells the test whose time it
/// crossed in -- the VLAN it is tagged with, which tells the network, and
/// the port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Taken {
    /// Where the frame's record begins in its capture's file.
    pub at_byte: usize,
    /// The VLAN the frame is tagged with, where it is.
    pub vlan: Option<u16>,
    /// The machine's port that took the connection.
    pub port: Port,
}

/// Each port of the machine whose card is `card` that took a connection of
/// the prober's, whose card is `prober`, in `capture`: a SYN-ACK, or a UDP
/// answer -- the machine's frame to the prober, from an address the
/// machine's card claims to ARP, so that what it only forwards, and a
/// neighbour's, is none. A UDP conversation is the prober's where its
/// datagram was the first of the two ports': what the machine asks of its
/// own accord -- an address, the time -- and is answered is none.
#[must_use]
pub fn taken(capture: &Capture, Card(card): Card, Card(prober): Card) -> Vec<Taken> {
    let own: Vec<Ipv4Addr> = capture
        .claimed
        .iter()
        .filter(|(claimant, _)| *claimant == card)
        .map(|(_, address)| *address)
        .collect();
    // The UDP conversations begun, and of them the ones the prober began.
    let (mut begun, mut opened) = (BTreeSet::new(), BTreeSet::new());
    let mut out = Vec::new();
    for frame in &capture.frames {
        let Carries::Ip(Packet {
            source,
            transport: Transport::Ports(segment),
            ..
        }) = &frame.carries
        else {
            continue;
        };
        let asking = frame.from_card == prober && frame.to_card == card;
        let answering = frame.from_card == card && frame.to_card == prober;
        // Each conversation by the machine's port and the prober's.
        let (from, to) = segment.ports;
        let port = match segment.protocol {
            Protocol::Udp if asking => {
                if begun.insert((to, from)) {
                    opened.insert((to, from));
                }
                continue;
            }
            Protocol::Udp if answering => {
                begun.insert((from, to));
                if !opened.contains(&(from, to)) {
                    continue;
                }
                Port::udp(from)
            }
            Protocol::Tcp if answering && segment.accepts => Port::tcp(from),
            Protocol::Tcp | Protocol::Udp => continue,
        };
        if own.contains(source) {
            out.push(Taken {
                at_byte: frame.at_byte,
                vlan: frame.vlan,
                port,
            });
        }
    }
    out
}

/// One IPv6 packet (RFC 8200, section 3), of a frame the capture `cut` or
/// kept whole: its fixed header of 40 bytes -- the payload's length, the
/// next header, the destination -- and a UDP datagram directly behind it
/// (RFC 768).
fn packet6(ip: &[u8], cut: bool) -> Option<Packet6> {
    if ip.first()? >> 4 != 6 {
        return None;
    }
    let payload = usize::from(word16(ip, 4)?);
    let destination: [u8; 16] = ip.get(24..40)?.try_into().ok()?;
    let next = match *ip.get(6)? {
        17 => {
            let datagram = ip.get(40..)?;
            let ports = (word16(datagram, 0)?, word16(datagram, 2)?);
            let length = payload.checked_sub(8)?;
            let bytes = datagram.get(8..).unwrap_or_default();
            let bytes = &bytes[..bytes.len().min(length)];
            Next::Udp {
                ports,
                said: Said {
                    bytes: bytes.to_vec(),
                    length,
                    complete: !cut && bytes.len() == length,
                },
            }
        }
        other => Next::Other(other),
    };
    Some(Packet6 {
        destination: Ipv6Addr::from(destination),
        next,
    })
}

/// A kind of IPv4 packet a card sent: where it went, and between which
/// ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent {
    /// Where it went.
    pub to: Ipv4Addr,
    /// Its transport, TCP or UDP, from the sender's port to the receiver's:
    /// none for any other protocol, for a fragment but its datagram's first,
    /// which carries no ports, and for a packet whose transport could not
    /// be read.
    pub ports: Option<(Protocol, u16, u16)>,
}

/// Each kind of IPv4 packet the card `card` sent in `capture` -- plain,
/// tagged or in a PPPoE session, its transport read or not -- once each:
/// those read in the order first sent, then those whose header alone was
/// read. Where a machine's own card sent, whatever it said there: what a
/// test holds a network to that may carry the test's own and nothing else.
#[must_use]
pub fn sent(capture: &Capture, Card(card): Card) -> Vec<Sent> {
    let read = capture
        .frames
        .iter()
        .filter(|frame| frame.from_card == card)
        .filter_map(|frame| match &frame.carries {
            Carries::Ip(packet) => Some(Sent {
                to: packet.destination,
                ports: match &packet.transport {
                    Transport::Ports(segment) => {
                        Some((segment.protocol, segment.ports.0, segment.ports.1))
                    }
                    Transport::Icmp { .. } | Transport::Fragment | Transport::Other(_) => None,
                },
            }),
            // What a card sent over IPv6 is no IPv4 packet's kind.
            Carries::Ip6(_) | Carries::Below(_) => None,
        });
    let unread = capture
        .unread
        .iter()
        .filter(|(from, _)| *from == card)
        .map(|(_, to)| Sent {
            to: *to,
            ports: None,
        });
    let mut out = Vec::new();
    for one in read.chain(unread) {
        if !out.contains(&one) {
            out.push(one);
        }
    }
    out
}

/// The resolvers a DHCP server's reply in `packet` names (RFC 2132, option
/// 6), where it is one: BOOTP's reply from port 67 to 68, its magic cookie,
/// then its options, each a code, a length and as many bytes -- but the pad,
/// a code alone, and the end.
fn handed_by_dhcp(packet: &Packet) -> impl Iterator<Item = Ipv4Addr> {
    let options = match &packet.transport {
        Transport::Ports(Segment {
            protocol: Protocol::Udp,
            ports: (67, 68),
            said,
            ..
        }) if said.bytes.first() == Some(&2) && said.bytes.get(236..240) == Some(&COOKIE[..]) => {
            &said.bytes[240..]
        }
        _ => &[],
    };
    let mut rest = options;
    let mut out = Vec::new();
    while let [code, length, ..] = *rest {
        if code == 0 {
            rest = &rest[1..];
            continue;
        }
        let Some(value) = rest.get(2..2 + usize::from(length)).filter(|_| code != 255) else {
            break;
        };
        if code == 6 {
            out.extend(
                value
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|bytes| Ipv4Addr::from(*bytes)),
            );
        }
        rest = &rest[2 + value.len()..];
    }
    out.into_iter()
}

/// DHCP's magic cookie, which BOOTP's options begin with (RFC 2131, section
/// 3).
const COOKIE: [u8; 4] = [99, 130, 83, 99];

/// The resolvers an IPCP Configure-Ack in `ipcp` agrees to (RFC 1877: the
/// primary's option 129, the secondary's 131), where it is one: its code,
/// an identifier, its length, then its options, each a type, a length that
/// counts both, and its value.
fn handed_by_ipcp(ipcp: &[u8]) -> impl Iterator<Item = Ipv4Addr> {
    let end = match (ipcp.first(), word16(ipcp, 2)) {
        (Some(2), Some(length)) => usize::from(length).min(ipcp.len()),
        _ => 0,
    };
    let mut rest = ipcp.get(4..end).unwrap_or_default();
    let mut out = Vec::new();
    while let [kind, length, ..] = *rest {
        let Some(value) = rest.get(2..usize::from(length)) else {
            break;
        };
        if let (129 | 131, Ok(bytes)) = (kind, <[u8; 4]>::try_from(value)) {
            out.push(Ipv4Addr::from(bytes));
        }
        rest = &rest[2 + value.len()..];
    }
    out.into_iter()
}

/// How long before or after a flow out of the machine a frame of the same
/// flow may have come into it on another wire, for the flow to be routed
/// rather than the machine's own.
const ROUTED_WITHIN: f64 = 2.0;

/// A conversation's protocol and its two ends, the lower first.
type Flow = (Protocol, ((Ipv4Addr, u16), (Ipv4Addr, u16)));

/// What a capture says of one conversation.
struct Conversation {
    /// The end that opened it: the first to send.
    opened_by: (Ipv4Addr, u16),
    opened_at: f64,
    /// What the machine's end said first, and which end that is.
    first_said: Option<((Ipv4Addr, u16), Said)>,
}

/// What the machine said that is none of what it may say, in `capture` --
/// every frame of every card of its, `machine` their hardware addresses --
/// against what `declared` says of it: a line each, the same said once.
#[must_use]
pub fn findings(capture: &Capture, machine: &[Card], declared: &Declared) -> Vec<String> {
    classified(capture, machine, declared)
        .iter()
        .filter_map(Verdict::finding)
        .map(str::to_owned)
        .collect()
}

/// The machine's own addresses in `capture`, each once: what its cards,
/// `machine`, say they have to ARP, and their source in a PPPoE session.
fn own_addresses(capture: &Capture, machine: &[Card]) -> Vec<Ipv4Addr> {
    let mut own: Vec<Ipv4Addr> = capture
        .claimed
        .iter()
        .filter(|(card, _)| machine.contains(&Card(*card)))
        .map(|(_, address)| *address)
        .chain(
            capture
                .frames
                .iter()
                .filter_map(|frame| match &frame.carries {
                    Carries::Ip(packet)
                        if packet.in_session && machine.contains(&Card(frame.from_card)) =>
                    {
                        Some(packet.source)
                    }
                    _ => None,
                }),
        )
        .collect();
    own.sort_unstable();
    own.dedup();
    own
}

/// Each verdict the frames and conversations of the machine's own in
/// `capture` come to, against what `declared` says of it: each once, in the
/// order first met.
///
/// The machine's own are those one end of which is its own address -- what
/// it says it has, to ARP, or in a PPPoE session -- and not those it only
/// forwards between two others, nor what it masquerades for a client, from
/// the client's port or with the client's echo identifier. Of IPv6, which
/// the machine forwards none of, every frame of its cards is its own.
#[must_use]
pub fn classified(capture: &Capture, machine: &[Card], declared: &Declared) -> Vec<Verdict> {
    let ours = |frame: &Frame| machine.contains(&Card(frame.from_card));
    let own = own_addresses(capture, machine);
    // The resolvers the networks the machine joins named to it: by another
    // card than its own, which names none to itself.
    let named: Vec<Ipv4Addr> = capture
        .named
        .iter()
        .filter(|(card, _)| !machine.contains(&Card(*card)))
        .map(|(_, address)| *address)
        .collect();
    let mut out: Vec<Verdict> = Vec::new();
    let mut said = |verdict: Verdict| {
        if !out.contains(&verdict) {
            out.push(verdict);
        }
    };
    let link = Link {
        own: &own,
        networks: &declared.provides,
    };
    let mut flows: BTreeMap<Flow, Conversation> = BTreeMap::new();
    for frame in &capture.frames {
        let card = ours(frame);
        match &frame.carries {
            Carries::Ip(packet) => {
                let mine = card
                    && (own.contains(&packet.source) || packet.source == Ipv4Addr::UNSPECIFIED);
                match &packet.transport {
                    // Multicast DNS, datagram by datagram: each is a message
                    // of its own, which no other vouches for.
                    Transport::Ports(segment)
                        if mine
                            && let Some(way) = multicast_dns_way(
                                segment,
                                packet.destination,
                                &declared.provides,
                            ) =>
                    {
                        said(multicast_dns(way, &segment.said, packet.destination, &link));
                    }
                    Transport::Ports(segment) => noted(&mut flows, frame.at, packet, segment, mine),
                    _ if !mine => {}
                    Transport::Icmp { kind, id } => {
                        if let Some(verdict) =
                            icmp(&capture.frames, (frame.at, packet), (*kind, *id), &ours)
                        {
                            said(verdict);
                        }
                    }
                    // IGMP to a group of the local network control block
                    // (RFC 5771), which no router forwards.
                    Transport::Other(2) if packet.destination.octets()[..3] == [224, 0, 0] => {
                        said(Verdict::Clear(Clear::Igmp));
                    }
                    Transport::Other(number) => said(Verdict::Finding(format!(
                        "IP protocol {number} to {}, which no row names",
                        packet.destination
                    ))),
                    // A later fragment's bytes are not read: one whose first
                    // fragment the capture holds goes on with what that first
                    // began, which was judged by its own bytes alone (the
                    // datagram is not reassembled; roadmap M4.115's Waits);
                    // one whose first the capture does not hold is a finding.
                    Transport::Fragment => {
                        if !begun(&capture.frames, packet, &ours) {
                            said(Verdict::Finding(format!(
                                "a fragment of datagram {} to {}, whose first fragment the \
                                 capture does not hold",
                                packet.fragmented.0, packet.destination
                            )));
                        }
                    }
                }
            }
            Carries::Ip6(packet) if card => said(over_ipv6(packet, &link)),
            Carries::Below(below) if card => said(unrouted(*below)),
            Carries::Ip6(_) | Carries::Below(_) => {}
        }
    }
    for ((protocol, ends), flow) in &flows {
        let Some((end, first)) = &flow.first_said else {
            continue;
        };
        let peer = if *end == ends.0 { ends.1 } else { ends.0 };
        let answering = *end != flow.opened_by;
        if !answering && masqueraded(&capture.frames, *protocol, (*end, peer), flow, &ours) {
            continue;
        }
        said(judged(
            *protocol,
            answering,
            (*end, peer),
            first,
            (declared, &named),
        ));
    }
    out
}

/// Whether a later fragment of `packet`'s datagram, of the machine's own,
/// has its first fragment among `frames`: the same source, destination and
/// identification, from a card of the machine's, of offset nought with more
/// to follow (RFC 791, section 3.2).
fn begun(frames: &[Frame], packet: &Packet, ours: &impl Fn(&Frame) -> bool) -> bool {
    frames.iter().any(|frame| {
        ours(frame)
            && matches!(
                &frame.carries,
                Carries::Ip(first) if first.source == packet.source
                    && first.destination == packet.destination
                    && first.fragmented == (packet.fragmented.0, true)
                    && !matches!(first.transport, Transport::Fragment)
            )
    })
}

/// What a frame of the machine's own below IP is: ARP, the layer 2 update
/// and PPPoE's discovery are rows, and of a PPP session its control and its
/// authentication; anything else is a finding.
fn unrouted(below: Below) -> Verdict {
    match below {
        Below::Arp => Verdict::Clear(Clear::Arp),
        Below::Layer2Update => Verdict::Clear(Clear::Layer2Update),
        Below::PppoeDiscovery => Verdict::Clear(Clear::PppoeDiscovery),
        // LCP, IPCP, IPv6CP and CCP.
        Below::Ppp(0xc021 | 0x8021 | 0x8057 | 0x80fd) => Verdict::Clear(Clear::PppControl),
        // PAP and CHAP.
        Below::Ppp(0xc023 | 0xc223) => Verdict::Clear(Clear::PppAuthentication),
        Below::Ppp(protocol) => {
            Verdict::Finding(format!("PPP protocol {protocol:#06x}, which no row names"))
        }
        Below::Unread(kind) => Verdict::Finding(format!(
            "a frame of EtherType {kind:#06x} that holds no packet the classification reads"
        )),
        Below::Other(kind) => Verdict::Finding(format!(
            "a frame of EtherType {kind:#06x}, which no row names"
        )),
    }
}

/// `segment` of `packet`, at `at`, noted in its conversation of `flows`:
/// what the machine said first in it, where `mine`.
fn noted(
    flows: &mut BTreeMap<Flow, Conversation>,
    at: f64,
    packet: &Packet,
    segment: &Segment,
    mine: bool,
) {
    let (source, destination) = (
        (packet.source, segment.ports.0),
        (packet.destination, segment.ports.1),
    );
    let ends = if source <= destination {
        (source, destination)
    } else {
        (destination, source)
    };
    let flow = flows
        .entry((segment.protocol, ends))
        .or_insert_with(|| Conversation {
            opened_by: source,
            opened_at: at,
            first_said: None,
        });
    if segment.opens {
        flow.opened_by = source;
        flow.opened_at = at;
    }
    if mine && !segment.said.bytes.is_empty() && flow.first_said.is_none() {
        flow.first_said = Some((source, segment.said.clone()));
    }
}

/// What an ICMP message of `kind` the machine sent is: an echo reply and
/// the errors (unreachable, time exceeded, parameter problem) are rows, an
/// echo it masquerades for a client is the client's, and anything else is
/// a finding.
fn icmp(
    frames: &[Frame],
    (at, packet): (f64, &Packet),
    (kind, id): (u8, u16),
    ours: &impl Fn(&Frame) -> bool,
) -> Option<Verdict> {
    let echoed = |frame: &Frame| {
        matches!(
            &frame.carries,
            Carries::Ip(Packet {
                destination,
                transport: Transport::Icmp { kind: 8, id: theirs },
                ..
            }) if *destination == packet.destination && *theirs == id
        ) && !ours(frame)
            && (at - frame.at).abs() <= ROUTED_WITHIN
    };
    match kind {
        0 => Some(Verdict::Clear(Clear::EchoReply)),
        3 | 11 | 12 => Some(Verdict::Clear(Clear::IcmpError)),
        8 if frames.iter().any(echoed) => None,
        _ => Some(Verdict::Finding(format!(
            "ICMP type {kind} to {}, which no row names",
            packet.destination
        ))),
    }
}

/// Whether a conversation the machine opened from `from` to `to` is a
/// client's it masquerades: the same destination asked from the same port by
/// somebody else's card, a moment before -- masquerading keeps a client's
/// port where it is free.
fn masqueraded(
    frames: &[Frame],
    protocol: Protocol,
    (from, to): ((Ipv4Addr, u16), (Ipv4Addr, u16)),
    flow: &Conversation,
    ours: &impl Fn(&Frame) -> bool,
) -> bool {
    frames.iter().any(|frame| {
        matches!(
            &frame.carries,
            Carries::Ip(Packet {
                destination,
                transport: Transport::Ports(Segment { protocol: carried, ports, .. }),
                ..
            }) if *carried == protocol && (*destination, ports.1) == to && ports.0 == from.1
        ) && !ours(frame)
            && (flow.opened_at - frame.at).abs() <= ROUTED_WITHIN
    })
}

/// What an encrypted or authenticated protocol `said` is, by its bytes:
/// `Some` naming it, `None` for anything else.
fn encrypted(protocol: Protocol, said: &Said) -> Option<&'static str> {
    let bytes = said.bytes.as_slice();
    // A TLS record of any kind: a handshake, an alert -- a server refusing
    // what an auditor offers it says so in one -- a change of cipher spec,
    // or application data.
    let tls = bytes.len() >= 2 && (0x14..=0x17).contains(&bytes[0]) && bytes[1] == 0x03;
    match protocol {
        Protocol::Tcp if tls => Some("TLS"),
        Protocol::Tcp if bytes.starts_with(b"SSH-") => Some("SSH"),
        Protocol::Udp if wireguard(said) => Some("WireGuard"),
        Protocol::Udp if nts(bytes) => Some("NTP with NTS"),
        _ => None,
    }
}

/// Whether `said` is a `WireGuard` message: its type and three reserved
/// zeros, at the length of its type -- an initiation 148 bytes, a response
/// 92, a cookie reply 64, data a header of 16 and a sealed packet padded to
/// 16 with its tag of 16.
fn wireguard(said: &Said) -> bool {
    said.bytes.len() >= 4
        && said.bytes[1..4] == [0, 0, 0]
        && match said.bytes[0] {
            1 => said.length == 148,
            2 => said.length == 92,
            3 => said.length == 64,
            4 => said.length >= 32 && said.length.is_multiple_of(16),
            _ => false,
        }
}

/// Whether `said` is NTP carrying NTS (RFC 8915): a version-4 header of 48
/// bytes, then an extension field of NTS's own -- the unique identifier,
/// a cookie, a cookie placeholder or the authenticator.
fn nts(said: &[u8]) -> bool {
    said.first().is_some_and(|first| (first >> 3) & 0x07 == 4)
        && word16(said, 48).is_some_and(|field| matches!(field, 0x0104 | 0x0204 | 0x0304 | 0x0404))
}

/// Whether `said` is DHCP's: BOOTP's request or reply over Ethernet.
fn dhcp(said: &[u8]) -> bool {
    said.len() >= 2 && matches!(said[0], 1 | 2) && said[1] == 1
}

/// Whether a datagram from the machine's port `ours` to `peer` is SSDP as
/// the reflector passes it on (decision 0284): from SSDP's or the
/// reflector's search port to SSDP's group, or to a peer on one of the
/// links the machine `provides` -- an answer to an asker, a search of a
/// host it reaches. The same ports toward anywhere else are judged as any
/// datagram is.
fn discovery(ours: u16, peer: (Ipv4Addr, u16), provides: &[(Ipv4Addr, u8)]) -> bool {
    matches!(ours, SSDP_PORT | REFLECTOR_SEARCH_PORT)
        && (peer == SSDP_GROUP || a_peer_on_links(peer.0, provides))
}

/// Whether `address` is a peer on one of the links the machine `provides`,
/// each its own address with the network's prefix: on it
/// ([`atomos_mdns::link::on_network`]), and, on a link of more than two
/// hosts, neither its network's address nor its broadcast address, which
/// name no one host (RFC 919, RFC 3021).
fn a_peer_on_links(address: Ipv4Addr, provides: &[(Ipv4Addr, u8)]) -> bool {
    provides.iter().any(|&(own, prefix)| {
        let host = u32::from(address) & u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
        atomos_mdns::link::on_network(address, (own, prefix))
            && (prefix > 30 || (host != 0 && host != u32::MAX >> prefix))
    })
}

/// How `segment`, of the machine's own, to `destination` goes, and between
/// which ports, where its addresses make it multicast DNS's: UDP to the
/// group's port 5353 ([`Clear::Mdns`]), or from port 5353 to a peer on one
/// of the links the machine `provides` ([`Clear::MdnsUnicast`], decision
/// 0284). `None` for
/// anything else, which is judged as any datagram is -- an answer from port
/// 5353 beyond those links among it.
fn multicast_dns_way(
    segment: &Segment,
    destination: Ipv4Addr,
    provides: &[(Ipv4Addr, u8)],
) -> Option<Way> {
    if segment.protocol != Protocol::Udp {
        None
    } else if (destination, segment.ports.1) == MDNS_GROUP {
        Some(Way::Group {
            from: segment.ports.0,
        })
    } else if segment.ports.0 == MDNS_PORT && a_peer_on_links(destination, provides) {
        Some(Way::Unicast {
            from: segment.ports.0,
            to: segment.ports.1,
        })
    } else {
        None
    }
}

/// What a datagram of multicast DNS's of the machine's own, going `way` to
/// `peer`, saying `said`, is:
/// its row where it conforms to RFC 6762 on the machine's `link`, as
/// atomos-mdns judges it -- the one judgement the reflector holds what it
/// passes on to as well -- or a finding that says why it does not.
fn multicast_dns(way: Way, said: &Said, peer: impl std::fmt::Display, link: &Link<'_>) -> Verdict {
    let datagram = Datagram {
        bytes: &said.bytes,
        whole: said.complete,
        way,
    };
    let (row, to) = match way {
        Way::Group { .. } => (Clear::Mdns, MDNS_PORT),
        Way::Unicast { to, .. } => (Clear::MdnsUnicast, to),
    };
    match atomos_mdns::link::conforming(&datagram, link) {
        Ok(_) => Verdict::Clear(row),
        Err(error) => Verdict::Finding(format!(
            "udp/{to} at {peer} is no multicast DNS: {}",
            atomos_error::said(&error)
        )),
    }
}

/// What an IPv6 packet of the machine's own is: multicast DNS to its group,
/// judged as over IPv4 ([`Clear::Mdns`]); and anything else a finding --
/// the machine provides no network over IPv6 (Q-570), so no unicast of
/// multicast DNS's goes to a link of its, and the rest of IPv6 is none of
/// the rows.
fn over_ipv6(packet: &Packet6, link: &Link<'_>) -> Verdict {
    match &packet.next {
        Next::Udp { ports, said }
            if (packet.destination, ports.1) == (MDNS_GROUP_V6, MDNS_PORT) =>
        {
            multicast_dns(Way::Group { from: ports.0 }, said, packet.destination, link)
        }
        Next::Udp { ports, said } => Verdict::Finding(format!(
            "udp/{} at {} over IPv6, which no row names: {}",
            ports.1,
            packet.destination,
            first_line(&said.bytes)
        )),
        Next::Other(next) => Verdict::Finding(format!(
            "IPv6 next header {next} to {}, which no row names",
            packet.destination
        )),
    }
}

/// What the machine said first in a conversation, at `end` to `peer` --
/// `answering` where the other end opened it -- is, against what `declared`
/// says of it and the resolvers the networks it joins `named`.
fn judged(
    protocol: Protocol,
    answering: bool,
    (end, peer): ((Ipv4Addr, u16), (Ipv4Addr, u16)),
    said: &Said,
    (declared, named): (&Declared, &[Ipv4Addr]),
) -> Verdict {
    let bytes = said.bytes.as_slice();
    // The link's own, whichever end began: DHCP between its two ports.
    // Multicast DNS of the machine's own is judged datagram by datagram,
    // before any conversation is.
    if protocol == Protocol::Udp {
        if matches!((end.1, peer.1), (67, 68) | (68, 67)) && dhcp(bytes) {
            return Verdict::Clear(Clear::Dhcp);
        }
        // SSDP, the reflector's, from a port it declares, whichever end
        // began: toward its group or a link the machine provides alone.
        let reflects = declared.answers.iter().any(|(port, speaks)| {
            *speaks == Speaks::Discovery && port.protocol == protocol && port.number == end.1
        });
        if reflects && discovery(end.1, peer, &declared.provides) {
            return Verdict::Clear(Clear::Ssdp);
        }
    }
    let (word, line) = (protocol.word(), first_line(bytes));
    if !answering {
        // What the machine asks itself: encrypted; or names, of a resolver
        // of its project the configuration names, or of one a network it
        // joins named, where it runs none of its own.
        return match (encrypted(protocol, said), peer.1, declared.names) {
            (Some(name), ..) => Verdict::Encrypted(name),
            (None, 53, asking)
                if declared.project_resolvers.contains(&peer.0)
                    && (asking == NamesAsked::OfTheNetwork
                        || of_the_project(protocol, bytes, &declared.project_zones)) =>
            {
                Verdict::Clear(Clear::DnsProject)
            }
            (None, 53, NamesAsked::OfTheNetwork) if named.contains(&peer.0) => {
                Verdict::Clear(Clear::DnsJoined)
            }
            _ => Verdict::Finding(format!(
                "{word}/{} at {} asked in the clear: {line}",
                peer.1, peer.0
            )),
        };
    }
    // What it answers: in the protocol the opening of the port declares.
    let speaks = declared
        .answers
        .iter()
        .find(|(port, _)| port.protocol == protocol && port.number == end.1)
        .map(|(_, speaks)| *speaks);
    let held = match speaks {
        // The reflector's port, answering a peer beyond the links the
        // machine provides: what reaches it there is no discovery of its.
        None | Some(Speaks::Discovery) => None,
        Some(Speaks::Ssh) => answered_in(protocol, said, "SSH"),
        Some(Speaks::Tls) => answered_in(protocol, said, "TLS"),
        Some(Speaks::WireGuard) => answered_in(protocol, said, "WireGuard"),
        Some(Speaks::Dhcp) => dhcp(bytes).then_some(Verdict::Clear(Clear::Dhcp)),
        Some(Speaks::Dns) => Some(Verdict::Clear(Clear::DnsServed)),
        // The clock: NTS where asked so, the time alone where not.
        Some(Speaks::Ntp) => Some(if nts(bytes) {
            Verdict::Encrypted("NTP with NTS")
        } else {
            Verdict::Clear(Clear::NtpServed)
        }),
        Some(Speaks::Service) => Some(Verdict::Declared),
    };
    held.unwrap_or_else(|| {
        Verdict::Finding(match speaks {
            None => format!(
                "{word}/{} answered {} on a port no opening names: {line}",
                end.1, peer.0
            ),
            Some(Speaks::Discovery) => format!(
                "{word}/{} answered {} in the clear, beyond the links it provides: {line}",
                end.1, peer.0
            ),
            Some(speaks) => format!(
                "{word}/{} answered {} other than in {}: {line}",
                end.1,
                peer.0,
                speaks.word()
            ),
        })
    })
}

/// Whether the DNS question `said` over `protocol` asks a name within one
/// of the project's `zones` (RFC 1035 section 4.1.2: the question's name
/// after the header's twelve bytes; over TCP, after the message's length,
/// RFC 1035 section 4.2.2). A question unread asks none.
fn of_the_project(protocol: Protocol, said: &[u8], zones: &[String]) -> bool {
    let start = match protocol {
        Protocol::Tcp => 2,
        Protocol::Udp => 0,
    };
    let Ok((asked, _)) = atomos_dns::name::read(said, start + 12, start) else {
        return false;
    };
    zones
        .iter()
        .filter_map(|zone| zone.parse::<Name>().ok())
        .any(|zone| asked.is_within(&zone))
}

/// `said` as the encrypted protocol `name`, where it is that one.
fn answered_in(protocol: Protocol, said: &Said, name: &'static str) -> Option<Verdict> {
    (encrypted(protocol, said) == Some(name)).then_some(Verdict::Encrypted(name))
}

/// The first line of `said`, as far as forty printable bytes go, what is
/// not printable a dot.
fn first_line(said: &[u8]) -> String {
    said.iter()
        .take_while(|byte| **byte != b'\r' && **byte != b'\n')
        .take(40)
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                char::from(*byte)
            } else {
                '.'
            }
        })
        .collect()
}

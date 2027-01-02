// SPDX-License-Identifier: Apache-2.0

//! The application protocols atomos knows, and what a service speaks.
//!
//! "Services, never ports" (Q-336, the owner, 2026-12-10): a service says
//! which protocol it answers in -- `speaks: [https]` -- and its ports follow
//! from the protocol's standard, so that the documentation and the risk
//! analysis understand what is meant. Whether the internet has any business
//! reaching a service is its protocol's judgement ([`Judgement`]), never a
//! port number's: PostgreSQL moved to 15432 is still a database, and a web
//! application on 5432 is none.
//!
//! A port is written only where the software listens elsewhere than its
//! protocol's standard, a difference of the environment as a `WireGuard`
//! port is: `postgresql/15432`. Software no protocol of the catalogue
//! describes is written by its transport and port, `tcp/7777`, and is
//! unlisted: the risk analysis cannot judge it, and where the
//! internet reaches it, it says so and holds the build until the
//! configuration acknowledges what it is (Q-479: a warning when in doubt).
//!
//! The catalogue has two levels. Every protocol belongs to one [`Family`],
//! what it is used for -- `web`, `mail`, `calls`, `vpn`, `push`, and the
//! legacy protocols of a LAN among them -- so that what reads traffic by
//! its use selects families of this one table rather than writing ports a
//! second time: a guest network's outward allowlist (Q-561, roadmap
//! M5.125), the outward denylist of internal networks (M5.124), and what a
//! route carries, `carries: [web, mail]` (decision D-20261222-2056-16, the
//! coordinator's answer (a) to F-A1, roadmap M5.67).
//!
//! Each protocol carries two sets of ports, for its two kinds of reader.
//! What opens -- a service, and a route, which carries its families'
//! servers' ports ([`served`]) -- reads the ports a server of it answers on
//! ([`Assignment`]): HTTPS's tcp/443, and no UDP port nothing answers on. A
//! list that shuts traffic out by its use reads the ports the IANA registry
//! assigns the protocol, over each transport it assigns
//! ([`ApplicationProtocol::registered`], [`registered`]): SMB's tcp/445 and
//! udp/445, so that a denylist leaves no half of what the registry gives
//! the protocol open.
//!
//! Two layers have the word protocol: the transport -- TCP or UDP,
//! [`Protocol`], which a port is a number of -- and the application
//! protocol above it, an [`ApplicationProtocol`] of the catalogue, which a
//! service speaks.

use std::fmt;
use std::str::FromStr;

use atomos_objects::NetworkControl;
use serde::de::{self, Deserialize, Deserializer, Visitor};

use crate::schema::firewall::{Port, Protocol};

/// What an application protocol is used for: the upper level of the
/// catalogue, which what reads traffic by its use selects. A family of
/// application protocols, never an address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    /// The web: HTTP in each of its versions.
    Web,
    /// A person's mail: submitting it and reading it, as a phone does.
    Mail,
    /// Mail between servers: what a mail exchanger answers in.
    MailTransfer,
    /// Calls and video calls: signalling, and the relays media goes through.
    Calls,
    /// Virtual private networks.
    Vpn,
    /// The push services a phone keeps a connection to.
    Push,
    /// Messages relayed by a server: a person's chat, and what devices
    /// publish and subscribe to.
    Messaging,
    /// What a network runs for its own clients: names, addresses, time.
    Infrastructure,
    /// Databases and the stores that are queried as databases are.
    Database,
    /// Caches in memory.
    Cache,
    /// Administering a machine from elsewhere.
    Administration,
    /// The legacy protocols of a LAN: Windows's file sharing and its
    /// calls, SNMP, Telnet.
    LegacyLan,
    /// Printing: a print job sent to a printer, and its state asked.
    Printing,
    /// A camera's or a media server's stream asked for and controlled, the
    /// stream itself where it is interleaved in that connection -- never
    /// RTP over UDP, a flow of its own on ports each session negotiates.
    Streaming,
}

impl Family {
    /// Every family, in the catalogue's order.
    pub const ALL: [Self; 14] = [
        Self::Web,
        Self::Mail,
        Self::MailTransfer,
        Self::Calls,
        Self::Vpn,
        Self::Push,
        Self::Messaging,
        Self::Infrastructure,
        Self::Database,
        Self::Cache,
        Self::Administration,
        Self::LegacyLan,
        Self::Printing,
        Self::Streaming,
    ];

    /// What a refusal of an entry of `carries` names as expected.
    pub const EXPECTED: &'static str = "a family of atomos's protocol catalogue, such as web, \
                                        mail, calls or vpn -- the families: \
                                        docs/schema/protocols.md";

    /// The word the catalogue's page and a route's `carries` name it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Mail => "mail",
            Self::MailTransfer => "mail_transfer",
            Self::Calls => "calls",
            Self::Vpn => "vpn",
            Self::Push => "push",
            Self::Messaging => "messaging",
            Self::Infrastructure => "infrastructure",
            Self::Database => "database",
            Self::Cache => "cache",
            Self::Administration => "administration",
            Self::LegacyLan => "legacy_lan",
            Self::Printing => "printing",
            Self::Streaming => "streaming",
        }
    }

    /// What its protocols are, for a person: the catalogue's page's row
    /// and the field table's word.
    #[must_use]
    pub const fn help(self) -> &'static str {
        match self {
            Self::Web => "HTTP in each of its versions",
            Self::Mail => "A person's mail: submitting it and reading it, as a phone does",
            Self::MailTransfer => "Mail between servers: what a mail exchanger answers in",
            Self::Calls => "Calls and video calls: signalling, and the relays media goes through",
            Self::Vpn => "Virtual private networks",
            Self::Push => "The push services a phone keeps a connection to",
            Self::Messaging => {
                "Messages relayed by a server: a person's chat, and what devices publish and \
                 subscribe to"
            }
            Self::Infrastructure => {
                "What a network runs for its own clients: names, addresses, time"
            }
            Self::Database => "Databases, and the stores queried as databases are",
            Self::Cache => "Caches in memory",
            Self::Administration => "Administering a machine from elsewhere",
            Self::LegacyLan => {
                "The legacy protocols of a LAN: Windows's file sharing and its calls, SNMP, Telnet"
            }
            Self::Printing => "Printing: a print job sent to a printer, and its state asked",
            Self::Streaming => {
                "A camera's or a media server's stream asked for and controlled, the stream itself \
                 interleaved in that connection"
            }
        }
    }

    /// The family named `word`, if any.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|family| family.word() == word)
    }
}

/// The ports the IANA registry assigns the protocols of `families`, each
/// once, in order: what a list that shuts traffic out by its use reads
/// ([`ApplicationProtocol::registered`]), never a second table of ports.
#[must_use]
pub fn registered(families: &[Family]) -> Vec<Port> {
    let mut ports: Vec<Port> = CATALOGUE
        .iter()
        .filter(|protocol| families.contains(&protocol.family))
        .flat_map(|protocol| protocol.registered.iter().copied())
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// The ports a server of each protocol of `families` answers on
/// ([`ApplicationProtocol::standard_ports`]), each once, in order: what a
/// route that names them carries (decision 0460, as the coordinator
/// amended it on 2026-12-31), so that it opens only what a server answers
/// on -- the web's tcp/80, tcp/443 and udp/443, no udp/80 -- and never a
/// second table of ports.
#[must_use]
pub fn served(families: &[Family]) -> Vec<Port> {
    let mut ports: Vec<Port> = CATALOGUE
        .iter()
        .filter(|protocol| families.contains(&protocol.family))
        .flat_map(|protocol| protocol.standard_ports().iter().copied())
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// The families, as the registry writes a closed list: made from
/// [`Family::ALL`] when this crate is built, never a second list typed
/// beside it.
const FAMILY_WORDS: [crate::schema::registry::Word; Family::ALL.len()] = {
    const NONE: crate::schema::registry::Word =
        crate::schema::registry::Word { word: "", help: "" };
    let mut words = [NONE; Family::ALL.len()];
    let mut at = 0;
    while at < words.len() {
        words[at] = crate::schema::registry::Word {
            word: Family::ALL[at].word(),
            help: Family::ALL[at].help(),
        };
        at += 1;
    }
    words
};

/// A family, as a route's `carries` writes it: one word of a closed list.
impl crate::schema::registry::Shaped for Family {
    const SHAPE: crate::schema::registry::Shape =
        crate::schema::registry::Shape::Value(crate::schema::registry::Value::Word(&FAMILY_WORDS));
}

impl fmt::Display for Family {
    /// As `carries` writes it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// Text that names no family, and why: what a route carries is named by
/// its use, never by a protocol of it or by a port (Q-336).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unfamiliar {
    /// A protocol of the catalogue, which a route carries as its family.
    #[error(
        "{name} is a protocol of the family {family}: a route carries what it is used for, by \
         family -- write {family}"
    )]
    Protocol {
        /// The protocol's name.
        name: &'static str,
        /// Its family's word.
        family: &'static str,
    },
    /// A transport and port, which no route carries by number (Q-336).
    #[error(
        "{written:?} is a port, and a route carries what it is used for, never a port (Q-336, \
         the owner's decision of 2026-12-10) -- write the family its protocol belongs to, {}",
        Family::EXPECTED
    )]
    Port {
        /// The text.
        written: String,
    },
    /// A word that names no family.
    #[error(
        "{word:?} is no family of atomos's protocol catalogue{}; expected {}",
        suggested(nearest),
        Family::EXPECTED
    )]
    Unknown {
        /// The word.
        word: String,
        /// The families' words near it.
        nearest: Vec<&'static str>,
    },
}

impl FromStr for Family {
    type Err = Unfamiliar;

    /// Read one from its word.
    fn from_str(word: &str) -> Result<Self, Unfamiliar> {
        if let Some(family) = Self::named(word) {
            return Ok(family);
        }
        if let Some(protocol) = named(word.split_once('/').map_or(word, |(name, _)| name)) {
            return Err(Unfamiliar::Protocol {
                name: protocol.name,
                family: protocol.family.word(),
            });
        }
        if crate::schema::firewall::parse_port(word).is_some() {
            return Err(Unfamiliar::Port {
                written: word.to_owned(),
            });
        }
        Err(Unfamiliar::Unknown {
            word: word.to_owned(),
            nearest: atomos_yaml::near::nearest(word, Self::ALL.into_iter().map(Self::word)),
        })
    }
}

impl<'de> Deserialize<'de> for Family {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// Reads an entry of `carries` from its word.
        struct Text;

        impl Visitor<'_> for Text {
            type Value = Family;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(Family::EXPECTED)
            }

            fn visit_str<E: de::Error>(self, written: &str) -> Result<Family, E> {
                written.parse().map_err(E::custom)
            }

            fn visit_u64<E: de::Error>(self, written: u64) -> Result<Family, E> {
                Err(E::custom(Unfamiliar::Port {
                    written: written.to_string(),
                }))
            }
        }

        deserializer.deserialize_any(Text)
    }
}

/// Whether the internet has any business reaching a service that speaks a
/// protocol (Q-336): the protocol's judgement, never its port's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judgement {
    /// An ordinary public service -- the web, mail, calls -- which builds
    /// silently where the internet reaches it.
    Ordinary,
    /// What has no business on the internet -- DHCP, DNS, NTP, databases,
    /// administration interfaces --, and why: what the finding says.
    NoBusiness(&'static str),
}

/// Where a server of a protocol answers by its standard: the ports a
/// service that speaks it opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assignment {
    /// The ports a server of it answers on: the registry's number, or the
    /// software's documented default where the registry gives it none, over
    /// the transports the protocol runs on.
    Ports(&'static [Port]),
    /// No port of its own, so a service names the one it answers on: over
    /// this transport.
    Unassigned(Protocol),
}

/// An application protocol of the catalogue: a record of data, each
/// field the same for every service that speaks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplicationProtocol {
    /// Its name, as `speaks` writes it: the protocol's common name in
    /// lower case, never a program's.
    pub name: &'static str,
    /// What it is, for a person.
    pub title: &'static str,
    /// The document that defines it.
    pub standard: &'static str,
    /// What it is used for.
    pub family: Family,
    /// Where a server of it answers by its standard: what a service that
    /// speaks it opens.
    pub assignment: Assignment,
    /// The ports the IANA registry assigns it, over each transport the
    /// registry assigns -- or, where it assigns the protocol none, the
    /// software's documented default: what a list that shuts traffic out
    /// by its use reads (M5.124), where what opens -- a route, an
    /// allowlist (M5.125) -- reads a server's ports. None for a protocol
    /// with no port of its own.
    pub registered: &'static [Port],
    /// Whether the internet has any business reaching it.
    pub internet: Judgement,
    /// The control a server of it takes of every network it answers on
    /// (decision 0276 point 1, judged over the project's machines by
    /// CD-F6 (a)): where its clients find a server by a broadcast or a
    /// multicast that every server there answers, so that two on one
    /// network serve its clients at once. None where a client asks only the
    /// server it is told of -- DNS, NTP -- which is the network's only
    /// where its DHCP names it.
    pub network_control: Option<NetworkControl>,
}

impl ApplicationProtocol {
    /// The ports its standard assigns it: none for one with no port of
    /// its own.
    #[must_use]
    pub fn standard_ports(&self) -> &'static [Port] {
        match self.assignment {
            Assignment::Ports(ports) => ports,
            Assignment::Unassigned(_) => &[],
        }
    }

    /// The one number every port of its standard has, where they share
    /// one: what a service may move. None where its standard assigns ports
    /// of several numbers, or none.
    #[must_use]
    pub fn standard_number(&self) -> Option<u16> {
        let Assignment::Ports(ports) = self.assignment else {
            return None;
        };
        let first = ports.first()?.number;
        ports
            .iter()
            .all(|port| port.number == first)
            .then_some(first)
    }
}

/// A database's judgement: every password and every flaw anybody has found
/// in it, tried by the internet's scanners.
const DATABASE: Judgement = Judgement::NoBusiness(
    "a database, against which the internet's scanners try every password and every flaw \
     anybody has found",
);

/// Administration from elsewhere: the first thing every scanner tries.
const ADMINISTRATION: Judgement = Judgement::NoBusiness(
    "an administration interface, the first thing every scanner tries -- a WireGuard access \
     keeps it off the internet altogether",
);

/// Windows's sharing, which only the LAN it serves should see.
const WINDOWS_SHARING: Judgement = Judgement::NoBusiness(
    "Windows's file and printer sharing, which only the LAN it serves should see and which \
     worms spread by",
);

/// The catalogue: every application protocol atomos knows, by family. A
/// server's ports are on the registry's number, or the software's
/// documented default where the registry gives it none, over the
/// transports the protocol runs on; the registered ports are the IANA
/// registry's, over each transport it assigns; its judgements those of
/// Q-336.
pub static CATALOGUE: &[ApplicationProtocol] = &[
    ApplicationProtocol {
        name: "http",
        title: "HTTP, in the clear",
        standard: "RFC 9110, RFC 9112",
        family: Family::Web,
        assignment: Assignment::Ports(&[Port::tcp(80)]),
        registered: &[Port::tcp(80), Port::udp(80)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "https",
        title: "HTTP over TLS",
        standard: "RFC 9110",
        family: Family::Web,
        assignment: Assignment::Ports(&[Port::tcp(443)]),
        registered: &[Port::tcp(443), Port::udp(443)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "http3",
        title: "HTTP/3, over QUIC",
        standard: "RFC 9114",
        family: Family::Web,
        assignment: Assignment::Ports(&[Port::udp(443)]),
        registered: &[Port::udp(443)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "submission",
        title: "Mail submitted by a person's program, STARTTLS",
        standard: "RFC 6409",
        family: Family::Mail,
        assignment: Assignment::Ports(&[Port::tcp(587)]),
        registered: &[Port::tcp(587), Port::udp(587)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "submissions",
        title: "Mail submitted by a person's program, over TLS",
        standard: "RFC 8314",
        family: Family::Mail,
        assignment: Assignment::Ports(&[Port::tcp(465)]),
        registered: &[Port::tcp(465)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "imap",
        title: "IMAP, STARTTLS",
        standard: "RFC 9051",
        family: Family::Mail,
        assignment: Assignment::Ports(&[Port::tcp(143)]),
        registered: &[Port::tcp(143)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "imaps",
        title: "IMAP over TLS",
        standard: "RFC 9051, RFC 8314",
        family: Family::Mail,
        assignment: Assignment::Ports(&[Port::tcp(993)]),
        registered: &[Port::tcp(993)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "pop3",
        title: "POP3, STARTTLS",
        standard: "RFC 1939",
        family: Family::Mail,
        assignment: Assignment::Ports(&[Port::tcp(110)]),
        registered: &[Port::tcp(110), Port::udp(110)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "pop3s",
        title: "POP3 over TLS",
        standard: "RFC 1939, RFC 8314",
        family: Family::Mail,
        assignment: Assignment::Ports(&[Port::tcp(995)]),
        registered: &[Port::tcp(995), Port::udp(995)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "smtp",
        title: "Mail between servers",
        standard: "RFC 5321",
        family: Family::MailTransfer,
        assignment: Assignment::Ports(&[Port::tcp(25)]),
        registered: &[Port::tcp(25), Port::udp(25)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "sip",
        title: "SIP, a call's signalling",
        standard: "RFC 3261",
        family: Family::Calls,
        assignment: Assignment::Ports(&[Port::udp(5060), Port::tcp(5060)]),
        registered: &[Port::tcp(5060), Port::udp(5060)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "sips",
        title: "SIP over TLS",
        standard: "RFC 3261",
        family: Family::Calls,
        assignment: Assignment::Ports(&[Port::tcp(5061)]),
        registered: &[Port::tcp(5061), Port::udp(5061)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "stun",
        title: "STUN and TURN, the relays a call's media goes through",
        standard: "RFC 8489, RFC 8656",
        family: Family::Calls,
        assignment: Assignment::Ports(&[Port::udp(3478), Port::tcp(3478)]),
        registered: &[Port::tcp(3478), Port::udp(3478)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "stuns",
        title: "STUN and TURN over TLS and DTLS",
        standard: "RFC 8489, RFC 8656",
        family: Family::Calls,
        assignment: Assignment::Ports(&[Port::udp(5349), Port::tcp(5349)]),
        registered: &[Port::tcp(5349), Port::udp(5349)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "ipsec",
        title: "IPsec's key exchange, IKEv2, and its passage through NAT",
        standard: "RFC 7296, RFC 3948",
        family: Family::Vpn,
        assignment: Assignment::Ports(&[Port::udp(500), Port::udp(4500)]),
        registered: &[
            Port::tcp(500),
            Port::udp(500),
            Port::tcp(4500),
            Port::udp(4500),
        ],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "openvpn",
        title: "OpenVPN",
        standard: "the OpenVPN protocol",
        family: Family::Vpn,
        assignment: Assignment::Ports(&[Port::udp(1194)]),
        registered: &[Port::tcp(1194), Port::udp(1194)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "wireguard",
        title: "WireGuard",
        standard: "the WireGuard protocol",
        family: Family::Vpn,
        assignment: Assignment::Ports(&[Port::udp(51820)]),
        registered: &[Port::udp(51820)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "apns",
        title: "Apple's push notification service",
        standard: "Apple Push Notification service",
        family: Family::Push,
        assignment: Assignment::Ports(&[Port::tcp(5223)]),
        registered: &[Port::tcp(5223)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "fcm",
        title: "Google's push notification service",
        standard: "Firebase Cloud Messaging",
        family: Family::Push,
        assignment: Assignment::Ports(&[Port::tcp(5228)]),
        registered: &[Port::tcp(5228)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "xmpp",
        title: "XMPP, a person's chat and presence: a client's connection, STARTTLS",
        standard: "RFC 6120, RFC 6121",
        family: Family::Messaging,
        assignment: Assignment::Ports(&[Port::tcp(5222)]),
        registered: &[Port::tcp(5222)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "xmppserver",
        title: "XMPP between servers, STARTTLS",
        standard: "RFC 6120",
        family: Family::Messaging,
        assignment: Assignment::Ports(&[Port::tcp(5269)]),
        registered: &[Port::tcp(5269)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "mqtt",
        title: "MQTT, what devices publish and subscribe to, in the clear",
        standard: "MQTT 5.0 (OASIS)",
        family: Family::Messaging,
        assignment: Assignment::Ports(&[Port::tcp(1883)]),
        registered: &[Port::tcp(1883), Port::udp(1883)],
        internet: Judgement::NoBusiness(
            "MQTT in the clear, whose every password and message anybody on the way reads -- \
             mqtts carries the same over TLS",
        ),
        network_control: None,
    },
    ApplicationProtocol {
        name: "mqtts",
        title: "MQTT over TLS",
        standard: "MQTT 5.0 (OASIS)",
        family: Family::Messaging,
        assignment: Assignment::Ports(&[Port::tcp(8883)]),
        registered: &[Port::tcp(8883), Port::udp(8883)],
        internet: Judgement::Ordinary,
        network_control: None,
    },
    ApplicationProtocol {
        name: "dns",
        title: "DNS",
        standard: "RFC 1035, RFC 7766",
        family: Family::Infrastructure,
        assignment: Assignment::Ports(&[Port::udp(atomos_dns::PORT), Port::tcp(atomos_dns::PORT)]),
        registered: &[Port::tcp(atomos_dns::PORT), Port::udp(atomos_dns::PORT)],
        internet: Judgement::NoBusiness(
            "DNS, which the internet uses to amplify floods at others with forged questions",
        ),
        network_control: None,
    },
    ApplicationProtocol {
        name: "dhcp",
        title: "DHCP",
        standard: "RFC 2131",
        family: Family::Infrastructure,
        assignment: Assignment::Ports(&[Port::udp(67)]),
        registered: &[Port::tcp(67), Port::udp(67), Port::tcp(68), Port::udp(68)],
        internet: Judgement::NoBusiness(
            "DHCP, which hands out a network's addresses and has nobody to serve outside it",
        ),
        // A client finds its server by a broadcast every server on the
        // network answers (RFC 2131 section 4.1).
        network_control: Some(NetworkControl::Dhcpv4),
    },
    ApplicationProtocol {
        name: "dhcpv6",
        title: "DHCPv6",
        standard: "RFC 9915",
        family: Family::Infrastructure,
        assignment: Assignment::Ports(&[Port::udp(547)]),
        registered: &[
            Port::tcp(546),
            Port::udp(546),
            Port::tcp(547),
            Port::udp(547),
        ],
        internet: Judgement::NoBusiness(
            "DHCPv6, which hands out a network's addresses and has nobody to serve outside it",
        ),
        // A client finds its server by a multicast every server on the
        // link answers (RFC 8415 section 18.2.1).
        network_control: Some(NetworkControl::Dhcpv6),
    },
    ApplicationProtocol {
        name: "ntp",
        title: "NTP",
        standard: "RFC 5905",
        family: Family::Infrastructure,
        assignment: Assignment::Ports(&[Port::udp(123)]),
        registered: &[Port::tcp(123), Port::udp(123)],
        internet: Judgement::NoBusiness(
            "a clock, which the internet uses to amplify floods at others with forged questions",
        ),
        network_control: None,
    },
    ApplicationProtocol {
        name: "ntske",
        title: "NTS's key establishment",
        standard: "RFC 8915",
        family: Family::Infrastructure,
        assignment: Assignment::Ports(&[Port::tcp(4460)]),
        registered: &[Port::tcp(4460)],
        internet: Judgement::NoBusiness(
            "a clock's key establishment, which only the clients of the network's own clock need",
        ),
        network_control: None,
    },
    ApplicationProtocol {
        name: "postgresql",
        title: "PostgreSQL's frontend and backend protocol",
        standard: "PostgreSQL's protocol",
        family: Family::Database,
        assignment: Assignment::Ports(&[Port::tcp(5432)]),
        registered: &[Port::tcp(5432), Port::udp(5432)],
        internet: DATABASE,
        network_control: None,
    },
    ApplicationProtocol {
        name: "mysql",
        title: "MySQL's and MariaDB's client protocol",
        standard: "MySQL's client and server protocol",
        family: Family::Database,
        assignment: Assignment::Ports(&[Port::tcp(3306)]),
        registered: &[Port::tcp(3306), Port::udp(3306)],
        internet: DATABASE,
        network_control: None,
    },
    ApplicationProtocol {
        name: "tds",
        title: "Microsoft SQL Server's Tabular Data Stream",
        standard: "MS-TDS",
        family: Family::Database,
        assignment: Assignment::Ports(&[Port::tcp(1433)]),
        registered: &[Port::tcp(1433), Port::udp(1433)],
        internet: DATABASE,
        network_control: None,
    },
    ApplicationProtocol {
        name: "oracle",
        title: "Oracle Database's listener",
        standard: "Oracle Net",
        family: Family::Database,
        assignment: Assignment::Ports(&[Port::tcp(1521)]),
        // The registry gives 1521 to another; Oracle's own are its TTC's.
        registered: &[
            Port::tcp(2483),
            Port::udp(2483),
            Port::tcp(2484),
            Port::udp(2484),
        ],
        internet: DATABASE,
        network_control: None,
    },
    ApplicationProtocol {
        name: "mongodb",
        title: "MongoDB's wire protocol",
        standard: "MongoDB's wire protocol",
        family: Family::Database,
        assignment: Assignment::Ports(&[Port::tcp(27017)]),
        registered: &[Port::tcp(27017)],
        internet: DATABASE,
        network_control: None,
    },
    ApplicationProtocol {
        name: "cql",
        title: "Cassandra's query language, natively",
        standard: "Cassandra's native protocol",
        family: Family::Database,
        assignment: Assignment::Ports(&[Port::tcp(9042)]),
        registered: &[Port::tcp(9042)],
        internet: DATABASE,
        network_control: None,
    },
    ApplicationProtocol {
        name: "couchdb",
        title: "CouchDB's HTTP interface",
        standard: "CouchDB's API",
        family: Family::Database,
        assignment: Assignment::Ports(&[Port::tcp(5984)]),
        registered: &[Port::tcp(5984), Port::udp(5984)],
        internet: DATABASE,
        network_control: None,
    },
    ApplicationProtocol {
        name: "redis",
        title: "Redis's serialisation protocol",
        standard: "RESP",
        family: Family::Database,
        assignment: Assignment::Ports(&[Port::tcp(6379)]),
        registered: &[Port::tcp(6379)],
        internet: DATABASE,
        network_control: None,
    },
    ApplicationProtocol {
        name: "memcache",
        title: "memcached's protocol",
        standard: "memcached's protocol",
        family: Family::Cache,
        assignment: Assignment::Ports(&[Port::tcp(11211), Port::udp(11211)]),
        registered: &[Port::tcp(11211), Port::udp(11211)],
        internet: Judgement::NoBusiness(
            "a cache, which the internet uses to amplify floods at others with forged questions",
        ),
        network_control: None,
    },
    ApplicationProtocol {
        name: "ssh",
        title: "SSH",
        standard: "RFC 4253",
        family: Family::Administration,
        assignment: Assignment::Ports(&[Port::tcp(22)]),
        registered: &[Port::tcp(22), Port::udp(22)],
        internet: ADMINISTRATION,
        network_control: None,
    },
    ApplicationProtocol {
        name: "rdp",
        title: "Remote Desktop Protocol",
        standard: "MS-RDPBCGR",
        family: Family::Administration,
        assignment: Assignment::Ports(&[Port::tcp(3389)]),
        registered: &[Port::tcp(3389), Port::udp(3389)],
        internet: ADMINISTRATION,
        network_control: None,
    },
    ApplicationProtocol {
        name: "rfb",
        title: "The remote framebuffer protocol, VNC's",
        standard: "RFC 6143",
        family: Family::Administration,
        assignment: Assignment::Ports(&[Port::tcp(5900)]),
        registered: &[Port::tcp(5900), Port::udp(5900)],
        internet: ADMINISTRATION,
        network_control: None,
    },
    ApplicationProtocol {
        name: "administration",
        title: "An administration interface, such as a web console",
        standard: "--",
        family: Family::Administration,
        assignment: Assignment::Unassigned(Protocol::Tcp),
        registered: &[],
        internet: ADMINISTRATION,
        network_control: None,
    },
    ApplicationProtocol {
        name: "telnet",
        title: "Telnet",
        standard: "RFC 854",
        family: Family::LegacyLan,
        assignment: Assignment::Ports(&[Port::tcp(23)]),
        registered: &[Port::tcp(23), Port::udp(23)],
        internet: Judgement::NoBusiness(
            "a login in the clear, whose every password anybody on the way reads",
        ),
        network_control: None,
    },
    ApplicationProtocol {
        name: "msrpc",
        title: "Windows's remote procedure calls, their endpoint mapper",
        standard: "MS-RPCE",
        family: Family::LegacyLan,
        assignment: Assignment::Ports(&[Port::tcp(135)]),
        registered: &[Port::tcp(135), Port::udp(135)],
        internet: WINDOWS_SHARING,
        network_control: None,
    },
    ApplicationProtocol {
        name: "profile",
        title: "The PROFILE naming system, long out of use",
        standard: "the IANA registry's profile",
        family: Family::LegacyLan,
        assignment: Assignment::Ports(&[Port::tcp(136), Port::udp(136)]),
        registered: &[Port::tcp(136), Port::udp(136)],
        internet: Judgement::NoBusiness(
            "a naming system long out of use, whose port lies among those of Windows's sharing, \
             which worms try as one",
        ),
        network_control: None,
    },
    ApplicationProtocol {
        name: "netbios",
        title: "NetBIOS over TCP/IP: its names, datagrams and sessions",
        standard: "RFC 1001, RFC 1002",
        family: Family::LegacyLan,
        assignment: Assignment::Ports(&[Port::udp(137), Port::udp(138), Port::tcp(139)]),
        registered: &[
            Port::tcp(137),
            Port::udp(137),
            Port::tcp(138),
            Port::udp(138),
            Port::tcp(139),
            Port::udp(139),
        ],
        internet: WINDOWS_SHARING,
        network_control: None,
    },
    ApplicationProtocol {
        name: "smb",
        title: "SMB, Windows's file sharing",
        standard: "MS-SMB2",
        family: Family::LegacyLan,
        assignment: Assignment::Ports(&[Port::tcp(445)]),
        registered: &[Port::tcp(445), Port::udp(445)],
        internet: WINDOWS_SHARING,
        network_control: None,
    },
    ApplicationProtocol {
        name: "snmp",
        title: "SNMP",
        standard: "RFC 3411",
        family: Family::LegacyLan,
        assignment: Assignment::Ports(&[Port::udp(161)]),
        registered: &[Port::tcp(161), Port::udp(161)],
        internet: Judgement::NoBusiness(
            "SNMP, which tells whoever asks how the machine is built and amplifies floods at \
             others",
        ),
        network_control: None,
    },
    ApplicationProtocol {
        name: "snmptrap",
        title: "SNMP's notifications",
        standard: "RFC 3411",
        family: Family::LegacyLan,
        assignment: Assignment::Ports(&[Port::udp(162)]),
        registered: &[Port::tcp(162), Port::udp(162)],
        internet: Judgement::NoBusiness(
            "SNMP's notifications, which only the network's own devices send",
        ),
        network_control: None,
    },
    ApplicationProtocol {
        name: "ipp",
        title: "The Internet Printing Protocol, over TLS or in the clear",
        standard: "RFC 8011, RFC 7472",
        family: Family::Printing,
        assignment: Assignment::Ports(&[Port::tcp(631)]),
        registered: &[Port::tcp(631), Port::udp(631)],
        internet: Judgement::NoBusiness(
            "a printer, which only the network it prints for should reach, and whose jobs and \
             flaws strangers would otherwise send it",
        ),
        network_control: None,
    },
    ApplicationProtocol {
        name: "appsocket",
        title: "AppSocket, a print job's bytes sent to a printer as they are",
        standard: "the IANA registry's pdl-datastream",
        family: Family::Printing,
        assignment: Assignment::Ports(&[Port::tcp(9100)]),
        registered: &[Port::tcp(9100), Port::udp(9100)],
        internet: Judgement::NoBusiness(
            "a printer's raw port, which prints whatever reaches it, from anybody, with no \
             account and no encryption",
        ),
        network_control: None,
    },
    ApplicationProtocol {
        name: "rtsp",
        title: "RTSP, a stream asked for and controlled, and the stream interleaved in its \
                connection, never RTP over UDP",
        standard: "RFC 7826, RFC 2326",
        family: Family::Streaming,
        assignment: Assignment::Ports(&[Port::tcp(554)]),
        registered: &[Port::tcp(554), Port::udp(554)],
        internet: Judgement::NoBusiness(
            "a camera's stream, which shows anybody who asks what the camera sees, and whose \
             firmware's flaws botnets spread by",
        ),
        network_control: None,
    },
];

/// The application protocol of the catalogue named `name`, if any.
#[must_use]
pub fn named(name: &str) -> Option<&'static ApplicationProtocol> {
    CATALOGUE.iter().find(|protocol| protocol.name == name)
}

/// Why a service that speaks what the catalogue does not describe is said
/// where the internet reaches it: nobody has judged it.
pub const UNLISTED: &str = "a protocol atomos's catalogue does not know, which it cannot judge -- \
                            name its protocol, or acknowledge what it is";

/// What a service answers in: one entry of its `speaks`, as the reader
/// accepts it and in no other way. Its form is private, so that no value
/// holds what the reader refuses -- a protocol with no port of its own
/// without one, a protocol of several port numbers moved, a standard port
/// written as if moved.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Spoken {
    form: Form,
}

/// What a service speaks, as a file writes it: read by its own reader
/// against the catalogue.
impl crate::schema::registry::Shaped for Spoken {
    const SHAPE: crate::schema::registry::Shape =
        crate::schema::registry::Shape::Value(crate::schema::registry::Value::Protocol);
}

/// The two forms an entry of `speaks` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// An application protocol of the catalogue, on its standard ports or
    /// moved to another number over the same transports: `https`,
    /// `postgresql/15432`.
    Catalogued {
        protocol: &'static ApplicationProtocol,
        moved: Option<u16>,
    },
    /// Software no protocol of the catalogue describes, by its transport
    /// and port: `tcp/7777`.
    Unlisted(Port),
}

impl Spoken {
    /// What it is spoken as: `https`, `postgresql/15432`, `tcp/7777`.
    pub const EXPECTED: &'static str = "an application protocol of atomos's catalogue, such as \
                                        https -- with its port after a slash where the software \
                                        listens elsewhere than the protocol's standard, \
                                        postgresql/15432 -- or, for software the catalogue does \
                                        not describe, its transport and port, tcp/7777";

    /// The application protocol of the catalogue it is, none for software
    /// the catalogue does not describe.
    #[must_use]
    pub fn protocol(&self) -> Option<&'static ApplicationProtocol> {
        match self.form {
            Form::Catalogued { protocol, .. } => Some(protocol),
            Form::Unlisted(_) => None,
        }
    }

    /// What the risk analysis judges it as, and so what a finding names it
    /// by: its protocol's name wherever it listens -- `postgresql`, moved
    /// or not -- or, for software the catalogue does not describe, its
    /// transport and port, all that is known of it.
    #[must_use]
    pub fn judged_as(&self) -> String {
        match self.form {
            Form::Catalogued { protocol, .. } => protocol.name.to_owned(),
            Form::Unlisted(port) => port.written(),
        }
    }

    /// Its protocol's name, or `unlisted` for software the catalogue does
    /// not describe: what an opening is said by.
    #[must_use]
    pub fn protocol_name(&self) -> &'static str {
        self.protocol().map_or("unlisted", |protocol| protocol.name)
    }

    /// The ports it answers on: its protocol's standard ones, or each of
    /// their transports on the number it is moved to, or its own.
    #[must_use]
    pub fn ports(&self) -> Vec<Port> {
        match self.form {
            Form::Catalogued {
                protocol,
                moved: None,
            } => protocol.standard_ports().to_vec(),
            Form::Catalogued {
                protocol,
                moved: Some(number),
            } => match protocol.assignment {
                Assignment::Ports(ports) => ports
                    .iter()
                    .map(|port| Port {
                        protocol: port.protocol,
                        number,
                    })
                    .collect(),
                Assignment::Unassigned(transport) => vec![Port {
                    protocol: transport,
                    number,
                }],
            },
            Form::Unlisted(port) => vec![port],
        }
    }

    /// Why the internet has no business reaching it, where it has none or
    /// nobody has judged it: none for an ordinary public service.
    #[must_use]
    pub fn no_business_on_the_internet(&self) -> Option<&'static str> {
        match self.protocol().map(|protocol| protocol.internet) {
            Some(Judgement::Ordinary) => None,
            Some(Judgement::NoBusiness(why)) => Some(why),
            None => Some(UNLISTED),
        }
    }
}

impl fmt::Display for Spoken {
    /// As `speaks` writes it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.form {
            Form::Catalogued {
                protocol,
                moved: None,
            } => formatter.write_str(protocol.name),
            Form::Catalogued {
                protocol,
                moved: Some(number),
            } => write!(formatter, "{}/{number}", protocol.name),
            Form::Unlisted(port) => formatter.write_str(&port.written()),
        }
    }
}

impl fmt::Debug for Spoken {
    /// As `speaks` writes it, rather than the catalogue's whole record.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Spoken")
            .field(&self.to_string())
            .finish()
    }
}

/// Text that is no entry of `speaks`, and why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unspoken {
    /// A word that names no protocol of the catalogue.
    #[error(
        "{word:?} is no application protocol atomos knows{}; software the catalogue does not \
         describe is written by its transport and port, tcp/<port> or udp/<port> -- the \
         catalogue: docs/schema/protocols.md",
        suggested(nearest)
    )]
    Unknown {
        /// The word.
        word: String,
        /// The protocols' names near it.
        nearest: Vec<&'static str>,
    },
    /// A port that is none: not a number from 1 to 65535, or none at all.
    #[error("expected {}, and found {written:?}", Spoken::EXPECTED)]
    Malformed {
        /// The text.
        written: String,
    },
    /// The standard port written after the protocol, which states nothing.
    #[error(
        "{number} is {name}'s own port by its standard: write {name} alone -- a port is \
         written only where the software listens elsewhere"
    )]
    Standard {
        /// The protocol's name.
        name: &'static str,
        /// Its port.
        number: u16,
    },
    /// A port written after a protocol whose standard assigns ports of
    /// several numbers, which one number cannot move.
    #[error(
        "{name} answers on several ports by its standard, {ports}, which one number does not \
         move: write {name} alone"
    )]
    Unmovable {
        /// The protocol's name.
        name: &'static str,
        /// Its ports, as the configuration writes them.
        ports: String,
    },
    /// A protocol with no port of its own, written without one.
    #[error(
        "{name} has no port of its own by any standard: write the port it answers on after \
         it, {name}/<port>"
    )]
    Unassigned {
        /// The protocol's name.
        name: &'static str,
    },
}

/// ` (did you mean ...?)`, where a protocol's name is near the word.
fn suggested(nearest: &[&'static str]) -> String {
    if nearest.is_empty() {
        String::new()
    } else {
        format!(" -- did you mean {}?", atomos_yaml::near::either(nearest))
    }
}

impl FromStr for Spoken {
    type Err = Unspoken;

    /// Read one from its text.
    fn from_str(text: &str) -> Result<Self, Unspoken> {
        let malformed = || Unspoken::Malformed {
            written: text.to_owned(),
        };
        let (word, number) = match text.split_once('/') {
            Some((word, number)) => {
                // A port as a number is written, without a leading zero:
                // what is read is what is said back.
                let number = Some(number)
                    .filter(|number| !number.starts_with('0'))
                    .and_then(crate::schema::networks::decimal::<u16>)
                    .ok_or_else(malformed)?;
                (word, Some(number))
            }
            None => (text, None),
        };
        let transport = match word {
            "tcp" => Some(Protocol::Tcp),
            "udp" => Some(Protocol::Udp),
            _ => None,
        };
        if let Some(protocol) = transport {
            let number = number.ok_or_else(malformed)?;
            return Ok(Self {
                form: Form::Unlisted(Port { protocol, number }),
            });
        }
        let protocol = named(word).ok_or_else(|| Unspoken::Unknown {
            word: word.to_owned(),
            nearest: atomos_yaml::near::nearest(
                word,
                CATALOGUE.iter().map(|protocol| protocol.name),
            ),
        })?;
        match (protocol.assignment, number) {
            (Assignment::Unassigned(_), None) => Err(Unspoken::Unassigned {
                name: protocol.name,
            }),
            (Assignment::Ports(ports), Some(number)) => match protocol.standard_number() {
                Some(standard) if standard == number => Err(Unspoken::Standard {
                    name: protocol.name,
                    number,
                }),
                Some(_) => Ok(Self {
                    form: Form::Catalogued {
                        protocol,
                        moved: Some(number),
                    },
                }),
                None => Err(Unspoken::Unmovable {
                    name: protocol.name,
                    ports: ports
                        .iter()
                        .map(|port| port.written())
                        .collect::<Vec<_>>()
                        .join(", "),
                }),
            },
            (_, moved) => Ok(Self {
                form: Form::Catalogued { protocol, moved },
            }),
        }
    }
}

impl<'de> Deserialize<'de> for Spoken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// Reads an entry of `speaks` from its text.
        struct Text;

        impl Visitor<'_> for Text {
            type Value = Spoken;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(Spoken::EXPECTED)
            }

            fn visit_str<E: de::Error>(self, written: &str) -> Result<Spoken, E> {
                written.parse().map_err(E::custom)
            }

            fn visit_u64<E: de::Error>(self, written: u64) -> Result<Spoken, E> {
                Err(E::custom(format!(
                    "{written} is a number and no protocol: write the protocol the service \
                     speaks, https, or, for software atomos's catalogue does not describe, its \
                     transport and port, tcp/{written}"
                )))
            }
        }

        deserializer.deserialize_any(Text)
    }
}

#[cfg(test)]
mod tests {
    use atomos_objects::NetworkControl;

    use super::{
        ApplicationProtocol, Assignment, CATALOGUE, Family, Judgement, Spoken, UNLISTED,
        Unfamiliar, Unspoken, named, registered, served,
    };
    use crate::schema::firewall::Port;

    /// The entry `text`, read.
    fn read(text: &str) -> Spoken {
        text.parse::<Spoken>()
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    }

    /// Verifies: REQ-SERVICES-16, REQ-SERVICES-17, REQ-SERVICES-18.
    /// Technique: exhaustive. Oracle: invariant.
    ///
    /// Every row of the catalogue: its name once and a word `speaks` reads
    /// as a protocol -- never a transport's --, its standard's ports once
    /// and none of another protocol's, so that two protocols never come to
    /// one port; its registered ports there exactly where it has ports of
    /// its own, each once, and none of another family's, so that a
    /// selection of families is one of whole protocols; and every family
    /// with a protocol of its own.
    #[test]
    fn the_catalogue_names_each_protocol_once_and_no_port_twice() {
        let mut registered: Vec<(Port, Family)> = Vec::new();
        for protocol in CATALOGUE {
            assert_eq!(
                protocol.registered.is_empty(),
                protocol.standard_ports().is_empty(),
                "{}",
                protocol.name
            );
            for (index, port) in protocol.registered.iter().enumerate() {
                assert!(
                    !protocol.registered[..index].contains(port),
                    "{}: {port:?} twice",
                    protocol.name
                );
                if let Some((_, family)) = registered.iter().find(|(other, _)| other == port) {
                    assert_eq!(*family, protocol.family, "{}: {port:?}", protocol.name);
                }
                registered.push((*port, protocol.family));
            }
        }
        let mut ports = Vec::new();
        for (index, protocol) in CATALOGUE.iter().enumerate() {
            assert!(
                CATALOGUE[..index]
                    .iter()
                    .all(|earlier| earlier.name != protocol.name),
                "{} twice",
                protocol.name
            );
            assert!(
                protocol
                    .name
                    .chars()
                    .all(|letter| letter.is_ascii_lowercase() || letter.is_ascii_digit())
                    && !matches!(protocol.name, "tcp" | "udp"),
                "{}",
                protocol.name
            );
            if let Assignment::Ports(own) = protocol.assignment {
                assert!(!own.is_empty(), "{}", protocol.name);
                for port in own {
                    assert!(!ports.contains(port), "{}: {port:?} twice", protocol.name);
                    ports.push(*port);
                }
            }
        }
        for family in Family::ALL {
            assert!(
                CATALOGUE.iter().any(|protocol| protocol.family == family),
                "{}",
                family.word()
            );
        }
    }

    /// Verifies: REQ-SERVICES-15. Technique: partition. Oracle:
    /// specification.
    ///
    /// Q-336's list, word for word: what has no business on the internet --
    /// DHCP, DNS, NTP, databases, administration interfaces -- and the
    /// ordinary public services, HTTPS and mail; each class of the
    /// catalogue's families that the list names judged as it says.
    #[test]
    fn q_336_s_list_has_no_business_on_the_internet_and_the_web_and_mail_are_ordinary() {
        for name in [
            "dhcp",
            "dhcpv6",
            "dns",
            "ntp",
            "ntske",
            "postgresql",
            "mysql",
            "redis",
            "mongodb",
            "ssh",
            "rdp",
            "administration",
        ] {
            let protocol = named(name).unwrap_or_else(|| panic!("{name}"));
            assert!(
                matches!(protocol.internet, Judgement::NoBusiness(_)),
                "{name}"
            );
        }
        for name in ["https", "http", "smtp", "submission", "imaps"] {
            let protocol = named(name).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(protocol.internet, Judgement::Ordinary, "{name}");
        }
        for protocol in CATALOGUE {
            if matches!(protocol.family, Family::Database | Family::Administration) {
                assert!(
                    matches!(protocol.internet, Judgement::NoBusiness(_)),
                    "{}",
                    protocol.name
                );
            }
            if matches!(protocol.family, Family::Web | Family::Mail) {
                assert_eq!(protocol.internet, Judgement::Ordinary, "{}", protocol.name);
            }
        }
    }

    /// Verifies: REQ-SERVICES-1, REQ-SERVICES-2, REQ-SERVICES-3. Technique:
    /// syntax, partition. Oracle: specification, relation.
    ///
    /// Each production of an entry -- a protocol alone, a protocol moved, a
    /// protocol with no port of its own and its port, a transport and port
    /// -- read with the ports its standard and RFC 6335's registry give
    /// it, and written back as it was read.
    #[test]
    fn an_entry_is_a_protocol_moved_or_not_or_a_transport_and_port() {
        for (text, protocol, ports) in [
            ("https", Some("https"), vec![Port::tcp(443)]),
            (
                "postgresql/15432",
                Some("postgresql"),
                vec![Port::tcp(15432)],
            ),
            (
                "administration/9090",
                Some("administration"),
                vec![Port::tcp(9090)],
            ),
            ("dns", Some("dns"), vec![Port::udp(53), Port::tcp(53)]),
            (
                "dns/5353",
                Some("dns"),
                vec![Port::udp(5353), Port::tcp(5353)],
            ),
            (
                "ipsec",
                Some("ipsec"),
                vec![Port::udp(500), Port::udp(4500)],
            ),
            ("tcp/7777", None, vec![Port::tcp(7777)]),
            ("udp/65535", None, vec![Port::udp(65535)]),
            ("tcp/1", None, vec![Port::tcp(1)]),
        ] {
            let spoken = read(text);
            assert_eq!(
                spoken.protocol().map(|protocol| protocol.name),
                protocol,
                "{text}"
            );
            assert_eq!(spoken.ports(), ports, "{text}");
            assert_eq!(spoken.to_string(), text);
            assert_eq!(format!("{spoken:?}"), format!("Spoken({text:?})"));
            assert_eq!(spoken.protocol_name(), protocol.unwrap_or("unlisted"));
        }
    }

    /// Verifies: REQ-SERVICES-14. Technique: partition. Oracle:
    /// specification.
    ///
    /// What a finding names an entry by: its protocol's name, the same on
    /// its standard ports and moved -- of one port number, of several, of
    /// none of its own -- and software the catalogue does not describe by
    /// its transport and port.
    #[test]
    fn an_entry_is_judged_as_its_protocol_wherever_it_listens() {
        for (text, judged_as) in [
            ("postgresql", "postgresql"),
            ("postgresql/15432", "postgresql"),
            ("dns/5353", "dns"),
            ("ipsec", "ipsec"),
            ("administration/9090", "administration"),
            ("tcp/7777", "tcp/7777"),
            ("udp/7777", "udp/7777"),
        ] {
            assert_eq!(read(text).judged_as(), judged_as, "{text}");
        }
    }

    /// Verifies: REQ-SERVICES-18. Technique: exhaustive. Oracle:
    /// specification -- the owner's denylist of M5.124 (Q-561, 2026-12-15
    /// ~22:50), "25, 135-139, 445, 23, 161 and 162", over both transports.
    ///
    /// The registered ports of the legacy protocols of a LAN and of mail
    /// between servers are that list exactly: 136 among them, and each
    /// number over TCP and UDP alike.
    #[test]
    fn the_legacy_lan_and_mail_transfer_families_are_m5_124_s_denylist() {
        let selected = registered(&[Family::LegacyLan, Family::MailTransfer]);
        let mut owners: Vec<Port> = [25, 135, 136, 137, 138, 139, 445, 23, 161, 162]
            .into_iter()
            .flat_map(|number| [Port::tcp(number), Port::udp(number)])
            .collect();
        owners.sort_unstable();
        assert_eq!(selected, owners);
    }

    /// Verifies: REQ-SERVICES-18. Technique: partition. Oracle:
    /// specification -- the IANA registry (service-names-port-numbers,
    /// read 2026-12-23).
    ///
    /// One protocol of each class of registration: both transports
    /// registered where a server answers on one (SMB, SNMP); one alone
    /// where the registry gives the other number to another protocol or
    /// reserves it (IMAP, submissions); the client's port beside the
    /// server's (DHCP); a number the registry gives another, and the
    /// protocol's own registered elsewhere (Oracle); none in the registry,
    /// the documented default (`WireGuard`); none of its own (an
    /// administration interface).
    #[test]
    fn each_protocol_carries_the_registry_s_ports_over_each_transport_it_assigns() {
        let registered = |name: &str| named(name).map(|protocol| protocol.registered);
        assert_eq!(
            registered("smb"),
            Some(&[Port::tcp(445), Port::udp(445)][..])
        );
        assert_eq!(
            named("smb").map(ApplicationProtocol::standard_ports),
            Some(&[Port::tcp(445)][..])
        );
        assert_eq!(
            registered("snmp"),
            Some(&[Port::tcp(161), Port::udp(161)][..])
        );
        assert_eq!(registered("imap"), Some(&[Port::tcp(143)][..]));
        assert_eq!(registered("submissions"), Some(&[Port::tcp(465)][..]));
        assert_eq!(
            registered("dhcp"),
            Some(&[Port::tcp(67), Port::udp(67), Port::tcp(68), Port::udp(68)][..])
        );
        assert_eq!(
            registered("oracle"),
            Some(
                &[
                    Port::tcp(2483),
                    Port::udp(2483),
                    Port::tcp(2484),
                    Port::udp(2484)
                ][..]
            )
        );
        assert_eq!(registered("wireguard"), Some(&[Port::udp(51820)][..]));
        assert_eq!(registered("administration"), Some(&[][..]));
    }

    /// Verifies: REQ-SERVICES-11. Technique: partition, boundary. Oracle:
    /// specification.
    ///
    /// Each class of text that is no entry, refused as what it is: the
    /// standard port written, a protocol of several numbers moved, one
    /// with no port of its own without one, a word no protocol's -- far
    /// from every name and near one --, and a port beyond its bounds (0,
    /// 65536), with a leading zero, with a sign, missing or not a number.
    #[test]
    fn what_is_no_entry_is_refused_as_what_it_is() {
        assert_eq!(
            "https/443".parse::<Spoken>(),
            Err(Unspoken::Standard {
                name: "https",
                number: 443
            })
        );
        assert_eq!(
            "netbios/1139".parse::<Spoken>(),
            Err(Unspoken::Unmovable {
                name: "netbios",
                ports: "udp/137, udp/138, tcp/139".to_owned()
            })
        );
        assert_eq!(
            "administration".parse::<Spoken>(),
            Err(Unspoken::Unassigned {
                name: "administration"
            })
        );
        assert_eq!(
            "gopher".parse::<Spoken>(),
            Err(Unspoken::Unknown {
                word: "gopher".to_owned(),
                nearest: Vec::new()
            })
        );
        assert_eq!(
            "postgres".parse::<Spoken>(),
            Err(Unspoken::Unknown {
                word: "postgres".to_owned(),
                nearest: vec!["postgresql"]
            })
        );
        for text in [
            "tcp/0",
            "tcp/0443",
            "tcp/65536",
            "https/0",
            "https/x",
            "tcp",
            "udp/",
            "tcp/+5",
        ] {
            assert_eq!(
                text.parse::<Spoken>(),
                Err(Unspoken::Malformed {
                    written: text.to_owned()
                }),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-SERVICES-11. Technique: partition. Oracle:
    /// specification.
    ///
    /// Each refusal says what to write instead.
    #[test]
    fn each_refusal_says_what_to_write() {
        for (text, said) in [
            ("https/443", "write https alone"),
            ("netbios/1139", "udp/137, udp/138, tcp/139"),
            ("administration", "administration/<port>"),
            ("postgres", "did you mean `postgresql`?"),
            ("gopher", "tcp/<port> or udp/<port>"),
            ("tcp", "tcp/7777"),
        ] {
            let refusal = text.parse::<Spoken>().expect_err("refused").to_string();
            assert!(refusal.contains(said), "{text}: {refusal}");
        }
    }

    /// Verifies: REQ-SERVICES-13. Technique: exhaustive. Oracle:
    /// specification.
    ///
    /// The judgement is the protocol's row of the catalogue for every
    /// protocol, on its standard ports and moved alike; and software the
    /// catalogue does not describe is judged by nobody, whatever its port.
    #[test]
    fn the_judgement_is_the_protocol_s_wherever_it_listens() {
        for protocol in CATALOGUE {
            let expected = match protocol.internet {
                Judgement::Ordinary => None,
                Judgement::NoBusiness(why) => Some(why),
            };
            let mut written = Vec::new();
            if protocol.standard_number().is_some() || protocol.standard_ports().is_empty() {
                written.push(format!("{}/40000", protocol.name));
            }
            if !protocol.standard_ports().is_empty() {
                written.push(protocol.name.to_owned());
            }
            for text in written {
                assert_eq!(
                    read(&text).no_business_on_the_internet(),
                    expected,
                    "{text}"
                );
            }
        }
        for text in ["udp/5432", "tcp/443", "tcp/40000"] {
            assert_eq!(read(text).no_business_on_the_internet(), Some(UNLISTED));
        }
    }

    /// Verifies: REQ-SERVICES-2. Technique: partition. Oracle:
    /// specification.
    ///
    /// What can be moved is a protocol whose standard ports share one
    /// number; one with several numbers, or none of its own, has none.
    #[test]
    fn only_a_protocol_of_one_standard_number_is_moved() {
        let standard = |name: &str| named(name).map(ApplicationProtocol::standard_number);
        assert_eq!(standard("dns"), Some(Some(53)));
        assert_eq!(standard("https"), Some(Some(443)));
        assert_eq!(standard("netbios"), Some(None));
        assert_eq!(standard("ipsec"), Some(None));
        assert_eq!(standard("administration"), Some(None));
        assert_eq!(
            named("administration").map(ApplicationProtocol::standard_ports),
            Some(&[][..])
        );
    }

    /// Verifies: REQ-SERVICES-16. Technique: exhaustive. Oracle:
    /// specification.
    ///
    /// Each family is named by the word the catalogue's page and the
    /// selections that read it -- M5.124's, M5.125's, a route's -- write.
    #[test]
    fn every_family_is_named_by_the_word_its_selections_write() {
        let words: Vec<&str> = Family::ALL.iter().map(|family| family.word()).collect();
        assert_eq!(
            words,
            [
                "web",
                "mail",
                "mail_transfer",
                "calls",
                "vpn",
                "push",
                "messaging",
                "infrastructure",
                "database",
                "cache",
                "administration",
                "legacy_lan",
                "printing",
                "streaming"
            ]
        );
    }

    /// Verifies: REQ-RESOURCE-66. Technique: exhaustive over the catalogue.
    /// Oracle: specification (RFC 2131 section 4.1, a client's DISCOVER
    /// broadcast that every server answers; RFC 8415 section 18.2.1, a
    /// client's SOLICIT to the multicast of every server; every other
    /// protocol of the catalogue is asked of the server a client is told
    /// of) -- DHCP's and `DHCPv6`'s servers take their network's control, and
    /// no other protocol's.
    #[test]
    fn only_the_protocols_a_client_finds_by_broadcast_take_their_network_s_control() {
        let controlled: Vec<(&str, NetworkControl)> = CATALOGUE
            .iter()
            .filter_map(|protocol| Some((protocol.name, protocol.network_control?)))
            .collect();
        assert_eq!(
            controlled,
            [
                ("dhcp", NetworkControl::Dhcpv4),
                ("dhcpv6", NetworkControl::Dhcpv6)
            ]
        );
    }

    /// Verifies: REQ-FIREWALL-235, REQ-SERVICES-18. Technique: exhaustive,
    /// metamorphic. Oracle: specification (protocols.md: a route carries
    /// its families' servers' ports, a denylist shuts out their registered
    /// ones, and a port of either belongs to one family alone) and the
    /// relation of a union.
    ///
    /// For each of the two readings, the ports a selection of families
    /// takes are its protocols' and no others; a selection of two is the
    /// union of each alone, and the two never share a port, so that a route
    /// that carries one family carries nothing of another's, and a denylist
    /// that names one shuts out nothing of another's.
    #[test]
    fn a_selection_of_families_takes_its_protocols_ports_alone() {
        /// A reading of a selection of families: the servers' ports or the
        /// registered ones.
        type Selection = fn(&[Family]) -> Vec<Port>;
        /// What one protocol gives that reading.
        type OfOne = fn(&ApplicationProtocol) -> &'static [Port];
        let readings: [(Selection, OfOne); 2] = [
            (served, ApplicationProtocol::standard_ports),
            (registered, |protocol| protocol.registered),
        ];
        for (selected, of) in readings {
            for family in Family::ALL {
                let mut own: Vec<Port> = CATALOGUE
                    .iter()
                    .filter(|protocol| protocol.family == family)
                    .flat_map(|protocol| of(protocol).iter().copied())
                    .collect();
                own.sort_unstable();
                own.dedup();
                assert_eq!(selected(&[family]), own, "{family}");
                for other in Family::ALL {
                    let mut union = selected(&[family]);
                    union.extend(selected(&[other]));
                    union.sort_unstable();
                    union.dedup();
                    assert_eq!(selected(&[family, other]), union, "{family}, {other}");
                    assert_eq!(selected(&[other, family]), union, "{other}, {family}");
                    if other != family {
                        assert!(
                            selected(&[family])
                                .iter()
                                .all(|port| !selected(&[other]).contains(port)),
                            "{family} and {other} share a port"
                        );
                    }
                }
            }
            assert_eq!(selected(&[]), Vec::<Port>::new());
        }
    }

    /// Verifies: REQ-FIREWALL-235. Technique: partition over the
    /// transports. Oracle: specification (the coordinator's ruling of
    /// 2026-12-31 on the review of decision 0460: a route carries the union
    /// of its families' servers' ports, and the registered ports stay the
    /// denylists'; RFC 9110 sections 4.2.1 and 4.2.2, RFC 9114 section 3.1: HTTP answers
    /// on tcp/80, HTTPS on tcp/443, HTTP/3 on udp/443).
    ///
    /// The web a route carries is tcp/80, tcp/443 and udp/443 -- not udp/80,
    /// which the registry assigns HTTP and no server answers on -- while a
    /// denylist of the web shuts out all four; printing is carried on TCP
    /// alone, its registered UDP ports never.
    #[test]
    fn a_route_carries_what_a_family_s_servers_answer_on_and_no_other_registered_port() {
        assert_eq!(
            served(&[Family::Web]),
            [Port::tcp(80), Port::tcp(443), Port::udp(443)]
        );
        assert_eq!(
            registered(&[Family::Web]),
            [Port::tcp(80), Port::tcp(443), Port::udp(80), Port::udp(443)]
        );
        assert_eq!(
            served(&[Family::Printing]),
            [Port::tcp(631), Port::tcp(9100)]
        );
        assert_eq!(
            served(&[Family::Administration]),
            [Port::tcp(22), Port::tcp(3389), Port::tcp(5900)]
        );
    }

    /// Verifies: REQ-FIREWALL-235. Technique: partition, syntax. Oracle:
    /// specification (D-20261222-2056-16: a route names the traffic it
    /// lets through by the families of the one catalogue, never by port;
    /// Q-336).
    ///
    /// Each family is read from its word and said back as it; a protocol's
    /// name is refused naming its family, a moved one too; a transport and
    /// port is refused as a port; a word near a family's offers it; a word
    /// far from every family offers none.
    #[test]
    fn a_family_is_read_from_its_word_and_nothing_else_is_one() {
        for family in Family::ALL {
            assert_eq!(family.word().parse::<Family>(), Ok(family));
            assert_eq!(family.to_string(), family.word());
            assert!(!family.help().is_empty(), "{family}");
        }
        for (written, refused) in [
            (
                "https",
                Unfamiliar::Protocol {
                    name: "https",
                    family: "web",
                },
            ),
            (
                "postgresql/15432",
                Unfamiliar::Protocol {
                    name: "postgresql",
                    family: "database",
                },
            ),
            (
                "tcp/443",
                Unfamiliar::Port {
                    written: "tcp/443".to_owned(),
                },
            ),
            (
                "wbe",
                Unfamiliar::Unknown {
                    word: "wbe".to_owned(),
                    nearest: vec!["web"],
                },
            ),
            (
                "everything",
                Unfamiliar::Unknown {
                    word: "everything".to_owned(),
                    nearest: Vec::new(),
                },
            ),
        ] {
            assert_eq!(written.parse::<Family>(), Err(refused), "{written}");
        }
        let said = atomos_error::said(&"https".parse::<Family>().expect_err("refused"));
        assert!(said.contains("write web"), "{said}");
        let said = atomos_error::said(&"tcp/443".parse::<Family>().expect_err("refused"));
        assert!(said.contains("never a port (Q-336"), "{said}");
        let said = atomos_error::said(&"wbe".parse::<Family>().expect_err("refused"));
        assert!(said.contains("did you mean `web`?"), "{said}");
    }

    /// Verifies: REQ-SERVICES-15, REQ-SERVICES-18. Technique: partition.
    /// Oracle: specification -- RFC 6120 section 14.7 (XMPP's client and
    /// server ports), the OASIS MQTT 5.0 standard section 4.2 with the IANA
    /// registry's `mqtt` and `secure-mqtt`, RFC 8011 and RFC 7472 (IPP),
    /// the registry's `pdl-datastream`, RFC 7826 (RTSP 2.0, which runs over
    /// TCP alone, where RFC 2326's RTSP 1.0 had UDP too) with the
    /// registry's `rtsp`, RFC 2326 section 10.12 and RFC 7826 Appendix C.2
    /// (a stream interleaved in RTSP's connection; RTP over UDP on ports
    /// each session negotiates otherwise); Q-336 and Q-479 (what has no
    /// business on the internet, and a protocol in the clear weaker than
    /// the standard warned).
    ///
    /// The rows forgottenjoin's J0874 asked for and those a route to a
    /// printers' or a cameras' network names: each on its standard's port,
    /// in its family, what sends passwords in the clear or reaches a
    /// printer or a camera judged as having no business on the internet,
    /// its TLS form and chat ordinary; and RTSP said to carry a stream
    /// interleaved in its connection alone, never RTP over UDP, which the
    /// route to its port does not carry.
    #[test]
    fn messaging_printing_and_streaming_are_judged_as_q_336_judges_the_others() {
        for (name, family, ports, ordinary) in [
            ("xmpp", Family::Messaging, &[Port::tcp(5222)][..], true),
            (
                "xmppserver",
                Family::Messaging,
                &[Port::tcp(5269)][..],
                true,
            ),
            ("mqtt", Family::Messaging, &[Port::tcp(1883)][..], false),
            ("mqtts", Family::Messaging, &[Port::tcp(8883)][..], true),
            ("ipp", Family::Printing, &[Port::tcp(631)][..], false),
            ("appsocket", Family::Printing, &[Port::tcp(9100)][..], false),
            ("rtsp", Family::Streaming, &[Port::tcp(554)][..], false),
        ] {
            let protocol = named(name).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(protocol.family, family, "{name}");
            assert_eq!(protocol.standard_ports(), ports, "{name}");
            assert_eq!(protocol.internet == Judgement::Ordinary, ordinary, "{name}");
        }
        assert_eq!(
            registered(&[Family::Messaging]),
            [
                Port::tcp(1883),
                Port::tcp(5222),
                Port::tcp(5269),
                Port::tcp(8883),
                Port::udp(1883),
                Port::udp(8883)
            ]
        );
        assert_eq!(
            registered(&[Family::Printing]),
            [
                Port::tcp(631),
                Port::tcp(9100),
                Port::udp(631),
                Port::udp(9100)
            ]
        );
        assert_eq!(
            registered(&[Family::Streaming]),
            [Port::tcp(554), Port::udp(554)]
        );
        assert_eq!(
            read("mqtt")
                .no_business_on_the_internet()
                .map(|why| why.contains("in the clear")),
            Some(true)
        );
        let rtsp = named("rtsp").map(|protocol| protocol.title);
        assert!(
            rtsp.is_some_and(
                |title| title.contains("interleaved") && title.contains("never RTP over UDP")
            ),
            "{rtsp:?}"
        );
        assert!(
            Family::Streaming.help().contains("interleaved"),
            "{}",
            Family::Streaming.help()
        );
    }
}

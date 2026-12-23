// SPDX-License-Identifier: Apache-2.0

//! What the configuration declares of a machine's traffic, as the claim
//! that its wires are encrypted carries it ([`super::Check::WiresEncrypted`]):
//! the one field the run that captured the machine's cards judges every
//! frame against (atomos-config's `traffic`, STD-SEC-59).

use std::net::Ipv4Addr;

use atomos_dns::name::Name;
use atomos_port::Port;

/// The protocol a machine answers in on a port it opens, by what the
/// opening is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Speaks {
    /// SSH: its own access, the backup's endpoint.
    Ssh,
    /// TLS: NTS's key exchange, the receiver of pushed versions, a pair's
    /// DHCP failover.
    Tls,
    /// The resolver it serves.
    Dns,
    /// The clock it serves: NTS where the client asks it so, else NTP in
    /// the clear.
    Ntp,
    /// The addresses it hands out.
    Dhcp,
    /// A `WireGuard` access or link.
    WireGuard,
    /// A service of the operator's own, in its own protocol: declared, and
    /// warned of where the internet reaches it (Q-200).
    Service,
    /// The reflector's multicast DNS and SSDP: to their groups, and to a
    /// device on a link it provides.
    Discovery,
}

impl Speaks {
    /// Every protocol a machine answers in.
    pub const ALL: [Self; 8] = [
        Self::Ssh,
        Self::Tls,
        Self::Dns,
        Self::Ntp,
        Self::Dhcp,
        Self::WireGuard,
        Self::Service,
        Self::Discovery,
    ];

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

    /// The protocol `word` names, as [`Speaks::word`] says it, where it
    /// names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|speaks| speaks.word() == word)
    }
}

/// How the machine asks for names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamesAsked {
    /// Its own resolver asks the upstreams over TLS (RFC 7858): a question
    /// of its own in the clear is a finding, to a resolver it declares as to
    /// any other.
    OverTls,
    /// It runs no resolver and asks one a network it joins names: a
    /// question to any other is a finding.
    OfTheNetwork,
}

impl NamesAsked {
    /// Both ways of asking.
    pub const ALL: [Self; 2] = [Self::OverTls, Self::OfTheNetwork];

    /// The word the claim's line says it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::OverTls => "over-tls",
            Self::OfTheNetwork => "of-the-network",
        }
    }

    /// The way `word` names, as [`NamesAsked::word`] says it, where it
    /// names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|asked| asked.word() == word)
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
    /// network this one is on, there.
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

    /// The declaration [`Declared::written`] says, read back, where `text`
    /// is one: five fields, each list as written -- a port, a protocol, a
    /// way of asking, a link, a resolver or a zone of no other form is none.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let [answers, names, provides, resolvers, zones] =
            text.split(';').collect::<Vec<_>>().try_into().ok()?;
        Some(Self {
            answers: entries(answers, |entry| {
                let (port, speaks) = entry.split_once('=')?;
                Some((Port::read(port)?, Speaks::read(speaks)?))
            })?,
            names: NamesAsked::read(names)?,
            provides: entries(provides, |link| {
                let (address, prefix) = link.split_once('/')?;
                let prefix = prefix.parse::<u8>().ok().filter(|prefix| *prefix <= 32)?;
                let read = (address.parse::<Ipv4Addr>().ok()?, prefix);
                // Only as written: `/+24` or `/024` is no link of the form,
                // though a number reads it.
                (format!("{}/{}", read.0, read.1) == link).then_some(read)
            })?,
            // Four decimal octets alone: the standard library refuses a
            // leading zero, a sign and every shorter form.
            project_resolvers: entries(resolvers, |resolver| resolver.parse().ok())?,
            // A name as DNS writes one, and never the root, which holds
            // every name.
            project_zones: entries(zones, |zone| {
                zone.parse::<Name>()
                    .ok()
                    .filter(|name| !name.is_root())
                    .map(|_| zone.to_owned())
            })?,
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

/// The list `field` says, `-` for none, each entry read by `entry`: none
/// where one of them is none.
fn entries<T>(field: &str, entry: impl Fn(&str) -> Option<T>) -> Option<Vec<T>> {
    if field == "-" {
        return Some(Vec::new());
    }
    field.split(',').map(entry).collect()
}

#[cfg(test)]
pub(super) mod tests {
    use std::net::Ipv4Addr;

    use atomos_port::Port;
    use proptest::prelude::*;

    use super::{Declared, NamesAsked, Speaks};

    #[test]
    fn every_word_reads_back_as_its_own_and_no_other() {
        // Technique: round trip over every value, and partition of the
        // words: each one's own, its case changed, empty. Oracle: the words
        // the claim's line writes (docs/boot/testd.md, `wires-encrypted`).
        for speaks in Speaks::ALL {
            assert_eq!(Speaks::read(speaks.word()), Some(speaks));
            assert_eq!(Speaks::read(&speaks.word().to_uppercase()), None);
        }
        for asked in NamesAsked::ALL {
            assert_eq!(NamesAsked::read(asked.word()), Some(asked));
        }
        assert_eq!(Speaks::read(""), None);
        assert_eq!(NamesAsked::read("over_tls"), None);
    }

    #[test]
    fn the_declaration_reads_back_as_it_is_written_and_no_other_form_is_one() {
        // Technique: example and partition of the malformed: each of the
        // five fields wrong in turn, and too few or too many of them.
        // Oracle: the form `Declared::written` documents.
        let declared = Declared {
            answers: vec![(Port::tcp(22), Speaks::Ssh), (Port::udp(53), Speaks::Dns)],
            names: NamesAsked::OverTls,
            provides: vec![(Ipv4Addr::new(192, 168, 10, 1), 24)],
            project_resolvers: vec![Ipv4Addr::new(192, 168, 46, 1)],
            project_zones: vec!["office.example.com".to_owned()],
        };
        let written = declared.written();
        assert_eq!(
            written,
            "tcp/22=ssh,udp/53=dns;over-tls;192.168.10.1/24;192.168.46.1;office.example.com"
        );
        assert_eq!(Declared::read(&written), Some(declared));
        assert_eq!(
            Declared::read("-;of-the-network;-;-;-"),
            Some(Declared {
                answers: Vec::new(),
                names: NamesAsked::OfTheNetwork,
                provides: Vec::new(),
                project_resolvers: Vec::new(),
                project_zones: Vec::new(),
            })
        );
        for refused in [
            "",
            "-;over-tls;-;-",
            "-;over-tls;-;-;-;-",
            "tcp/22;over-tls;-;-;-",
            "tcp/0=ssh;over-tls;-;-;-",
            "tcp/22=telnet;over-tls;-;-;-",
            "-;in-the-clear;-;-;-",
            "-;over-tls;192.168.10.1/33;-;-",
            "-;over-tls;192.168.10.1/024;-;-",
            "-;over-tls;192.168.10.1;-;-",
            "-;over-tls;-;192.168.046.1;-",
            "-;over-tls;-;-;.",
            "-;over-tls;-;-;a..b",
            "-;over-tls;-,-;-;-",
        ] {
            assert_eq!(Declared::read(refused), None, "{refused:?}");
        }
    }

    /// Any declaration there is.
    pub(in crate::claim) fn a_declaration() -> impl Strategy<Value = Declared> {
        (
            proptest::collection::vec(
                (
                    1..=u16::MAX,
                    any::<bool>(),
                    proptest::sample::select(Speaks::ALL.to_vec()),
                ),
                0..4,
            ),
            proptest::sample::select(NamesAsked::ALL.to_vec()),
            proptest::collection::vec((any::<u32>(), 0..=32u8), 0..3),
            proptest::collection::vec(any::<u32>(), 0..3),
            proptest::collection::vec("[a-z]{1,8}(\\.[a-z]{1,8}){0,2}", 0..3),
        )
            .prop_map(|(answers, names, provides, resolvers, zones)| Declared {
                answers: answers
                    .into_iter()
                    .map(|(number, tcp, speaks)| {
                        let port = if tcp {
                            Port::tcp(number)
                        } else {
                            Port::udp(number)
                        };
                        (port, speaks)
                    })
                    .collect(),
                names,
                provides: provides
                    .into_iter()
                    .map(|(address, prefix)| (Ipv4Addr::from(address), prefix))
                    .collect(),
                project_resolvers: resolvers.into_iter().map(Ipv4Addr::from).collect(),
                project_zones: zones,
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property over generated declarations. Oracle: the
        /// invariant that what is written reads back as itself.
        #[test]
        fn every_declaration_reads_back_as_itself(declared in a_declaration()) {
            prop_assert_eq!(Declared::read(&declared.written()), Some(declared));
        }
    }
}

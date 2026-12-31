// SPDX-License-Identifier: Apache-2.0

//! What the build tells the time service, in a file of its own, [`FILE`]:
//! the servers it keeps time from, whether it reads its hypervisor's clock,
//! and the image's date, before which no clock is ever set. Written by the
//! build with [`Configuration::written`] and read by the program with
//! [`Configuration::read`] -- one format, both sides (CONTRIBUTING §7,
//! "generated configuration is validated by the tool that reads it").
//!
//! ```yaml
//! # Written by atomos: ...
//! servers:
//!   - name: gw.lan.example.com
//!     nearby: true
//!   - name: ptbtime1.ptb.de
//!     addresses:
//!       - 192.53.103.108
//!   - name: ptbtime4.ptb.de
//! hypervisor: kvm
//! epoch: 1765843200
//! ```
//!
//! **A server's addresses beside its name** are where it is asked where
//! its name gives none, or none that agrees keys (the brief clockhints):
//! those atomos ships for the servers it recommends
//! ([`atomos_time_interface::hints`]) and those a project writes. A
//! locator, never a proof -- the key exchange still proves the name
//! ([`crate::synchronise::exchanged`]).
//!
//! **Agreement is counted per operator** (decision 0207, the owner's
//! time-service Q1): two servers of one operator share its fate -- its
//! clocks, its network, its mistakes -- so they are one vote.
//! [`operator`] says whose a server is from its name alone -- the
//! registrable domain it lies in, by the Public Suffix List -- and
//! [`Configuration::quorum`] how many operators must agree before the clock
//! is set: two wherever the file names servers of two operators or more,
//! one where it names one -- the project's own choice, written so. A
//! server named by its address, by a public suffix, by a name under a
//! top-level domain the list does not know (`lan`, `internal`) or under
//! `arpa` (`home.arpa`) is of no known operator and never raises the
//! count. The
//! hypervisor's clock is enough alone on a virtual machine, where the host
//! holds the guest's clock in its hands anyway; it is still outvoted by a
//! majority of operators that agree elsewhere.

use std::fmt::Write as _;
use std::net::IpAddr;

use atomos_ntp::key_exchange;
use atomos_publicsuffix::SuffixList;
use serde::Deserialize;

/// Where the file is: the interface's, which the build names too.
pub const FILE: &str = atomos_time_interface::CONFIGURATION;

/// What the time service is told.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    /// The servers it keeps time from over NTS, in the order they are
    /// asked: the clocks of the machines that run its networks first.
    #[serde(default)]
    pub servers: Vec<Server>,
    /// The hypervisor whose clock it reads, on a virtual machine built to.
    #[serde(default)]
    pub hypervisor: Option<Hypervisor>,
    /// The image's date, in seconds since 1970 (Q-244): no clock is set
    /// before it, and a certificate is judged at no earlier moment.
    pub epoch: i64,
}

/// A server to keep time from.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// Its name, or an IPv4 address: asked for NTS's keys on port 4460.
    pub name: String,
    /// Whether it is the clock of a machine that runs a network this one is
    /// on (Q-243): asked from every sixteen seconds on, as one network away
    /// it answers unsynchronised at first and is followed once it is not.
    #[serde(default)]
    pub nearby: bool,
    /// Where it is asked where its name gives no address, or none that
    /// agrees keys: each a locator
    /// ([`atomos_time_interface::hints::locator`]), the name still the one
    /// its certificate must carry.
    #[serde(default)]
    pub addresses: Vec<IpAddr>,
}

/// A hypervisor whose clock a virtual machine reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Hypervisor {
    /// KVM, whose clock a guest reads as a PTP clock, `/dev/ptp_kvm`
    /// (round 16, M5.7).
    Kvm,
}

impl Hypervisor {
    /// The word the file writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
        }
    }
}

/// Why a file is not the time service's.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The text is not atomos's YAML, or a value not what its field takes.
    #[error("{FILE} is not what the time service reads")]
    Unread(#[from] atomos_yaml::Error),
    /// A server's name that no server could have.
    #[error("{FILE}: {name:?} is neither a name nor an IPv4 address a server could have")]
    Unnamed {
        /// The name written.
        name: String,
    },
    /// A server named twice, which would vote twice.
    #[error("{FILE}: {name} is named twice, and would count twice")]
    Twice {
        /// The name written the second time.
        name: String,
    },
    /// An address beside a server's name that no server could be asked at,
    /// or one written twice, or one beside a server named by its address,
    /// which needs none.
    #[error("{FILE}: {address} cannot stand beside {name}: {why}")]
    Unlocated {
        /// The server's name.
        name: String,
        /// The address written.
        address: IpAddr,
        /// Why not.
        why: &'static str,
    },
    /// A date before 1970, which no image was built on.
    #[error("{FILE}: the image's date {epoch} lies before 1970")]
    Undated {
        /// The date written.
        epoch: i64,
    },
}

impl Configuration {
    /// The configuration `text` says.
    ///
    /// # Errors
    ///
    /// [`Error`]: the text is not atomos's YAML of this type, a server's
    /// name is none, a server is named twice, an address beside a name is
    /// none a server is asked at, or the date lies before 1970.
    pub fn read(text: &str) -> Result<Self, Error> {
        let configuration: Self = atomos_yaml::read(text)?;
        for (index, server) in configuration.servers.iter().enumerate() {
            if !server_name(&server.name) {
                return Err(Error::Unnamed {
                    name: server.name.clone(),
                });
            }
            if configuration.servers[..index]
                .iter()
                .any(|earlier| earlier.name.eq_ignore_ascii_case(&server.name))
            {
                return Err(Error::Twice {
                    name: server.name.clone(),
                });
            }
            located(server)?;
        }
        if configuration.epoch < 0 {
            return Err(Error::Undated {
                epoch: configuration.epoch,
            });
        }
        Ok(configuration)
    }

    /// The file as the build writes it, which [`Configuration::read`] reads
    /// back as this value.
    #[must_use]
    pub fn written(&self) -> String {
        let mut out = String::from(
            "# Written by atomos: the clock's sources and bounds, read by atomos-time\n\
             # (decision 0207). Rebuilt with every image; changes here are lost.\n",
        );
        if self.servers.is_empty() {
            out.push_str("servers: []\n");
        } else {
            out.push_str("servers:\n");
        }
        for server in &self.servers {
            let _ = writeln!(out, "  - name: {}", server.name);
            if server.nearby {
                out.push_str("    nearby: true\n");
            }
            if !server.addresses.is_empty() {
                out.push_str("    addresses:\n");
            }
            for address in &server.addresses {
                let _ = writeln!(out, "      - '{address}'");
            }
        }
        if let Some(hypervisor) = self.hypervisor {
            let _ = writeln!(out, "hypervisor: {}", hypervisor.word());
        }
        let _ = writeln!(out, "epoch: {}", self.epoch);
        out
    }

    /// How many known operators must agree before the clock is set
    /// (decision 0207), operators told by `suffixes`: two wherever servers
    /// of two known operators or more are written, one where one's are,
    /// none where no server of a known operator is -- the servers of none
    /// known then agree alone, as the configuration chose them.
    #[must_use]
    pub fn quorum(&self, suffixes: &SuffixList) -> usize {
        self.operators(suffixes).len().min(2)
    }

    /// How many of its servers of no known operator must agree besides:
    /// where it names no known operator, two wherever it names several of
    /// none known, one where it names one -- so that the first to answer
    /// never sets the clock alone; else none, its known operators the
    /// quorum.
    #[must_use]
    pub fn unattributed_quorum(&self, suffixes: &SuffixList) -> usize {
        if !self.operators(suffixes).is_empty() {
            return 0;
        }
        self.unattributed(suffixes).min(2)
    }

    /// How many of its servers are of no known operator, by the list
    /// `suffixes`.
    #[must_use]
    pub fn unattributed(&self, suffixes: &SuffixList) -> usize {
        self.servers
            .iter()
            .filter(|server| operator(&server.name, suffixes).is_none())
            .count()
    }

    /// The known operators of its servers, each once, by the list
    /// `suffixes`.
    #[must_use]
    pub fn operators(&self, suffixes: &SuffixList) -> Vec<String> {
        let mut operators: Vec<String> = self
            .servers
            .iter()
            .filter_map(|server| operator(&server.name, suffixes))
            .collect();
        operators.sort_unstable();
        operators.dedup();
        operators
    }
}

/// Whose server `name` is: the registrable domain it lies in -- its public
/// suffix and one label more, by the Public Suffix List `suffixes`, as an
/// operator registers one domain and names its servers under it, in zones
/// of any depth (`ptbtime1.ptb.de` is `ptb.de`'s, `sth1.nts.netnod.se` and
/// `nts.netnod.se` both `netnod.se`'s). None for an address, which says
/// nothing of whose it is; for a name that is a public suffix itself,
/// which anybody registers under; for one under a top-level domain the
/// list does not know, every network's own to name its servers in
/// ([`SuffixList::registrable`]); and for one under `arpa`, the
/// infrastructure domain (RFC 3172) no operator registers in -- its
/// `home.arpa` every home's own (RFC 8375), its `in-addr.arpa` and
/// `ip6.arpa` addresses again. In small letters, as DNS's names are the
/// same in either (RFC 4343): one operator is never two by how its
/// servers' names are written.
#[must_use]
pub fn operator(name: &str, suffixes: &SuffixList) -> Option<String> {
    if name.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    suffixes
        .registrable(name)
        .filter(|domain| domain.rsplit('.').next() != Some("arpa"))
}

/// `server`'s addresses, each one it can be asked at beside its name: a
/// locator, written once, beside a name rather than an address.
fn located(server: &Server) -> Result<(), Error> {
    for (index, address) in server.addresses.iter().enumerate() {
        let why = if server.name.parse::<IpAddr>().is_ok() {
            "a server named by its address is asked there and needs none beside it"
        } else if !atomos_time_interface::hints::locator(*address) {
            "no host is numbered so, or it is reached only with a zone"
        } else if server.addresses[..index].contains(address) {
            "it is written twice"
        } else {
            continue;
        };
        return Err(Error::Unlocated {
            name: server.name.clone(),
            address: *address,
            why,
        });
    }
    Ok(())
}

/// Whether `name` is a host name a server could have, or an IPv4 address:
/// as the configuration's `time.servers` takes them (Q-150), by the rule a
/// key exchange's answer is read by ([`key_exchange::host_name`]). The file
/// is the module's, which writes each name in its relative form
/// (`atomos_config`'s `Time::named`), so an absolute one -- which the
/// project's configuration and a key exchange's answer take, its one final
/// dot dropped -- is no name here.
fn server_name(name: &str) -> bool {
    name.parse::<std::net::Ipv4Addr>().is_ok() || key_exchange::host_name(name)
}

#[cfg(test)]
mod tests {
    use atomos_publicsuffix::SuffixList;
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{Configuration, Error, Hypervisor, Server, operator};

    /// The rules the tests' names end in, as the Public Suffix List writes
    /// them: `se` and `nl` with nothing under them, and suffixes deeper.
    fn suffixes() -> SuffixList {
        atomos_publicsuffix::read(
            "de\nse\nnl\ncom\nuk\nco.uk\n*.ck\n!www.ck\narpa\nhome.arpa\nin-addr.arpa\n",
        )
        .expect("a list")
    }

    fn server(name: &str, nearby: bool) -> Server {
        Server {
            name: name.to_owned(),
            nearby,
            addresses: Vec::new(),
        }
    }

    /// Verifies: REQ-TIME-176. Technique: partition. Oracle: relation.
    #[test]
    fn a_written_file_reads_back_as_itself() {
        let configuration = Configuration {
            servers: vec![
                server("gw.lan.example.com", true),
                Server {
                    addresses: vec![
                        "192.53.103.108".parse().expect("an address"),
                        "2001:638:610:be01::108".parse().expect("an address"),
                    ],
                    ..server("ptbtime1.ptb.de", false)
                },
                server("10.0.0.123", false),
            ],
            hypervisor: Some(Hypervisor::Kvm),
            epoch: 1_765_843_200,
        };
        let written = configuration.written();
        assert!(written.starts_with("# Written by atomos"), "{written}");
        let read = Configuration::read(&written)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(read, configuration);
        // And with nothing optional, nor a server at all.
        let bare = Configuration {
            servers: Vec::new(),
            hypervisor: None,
            epoch: 0,
        };
        let written = bare.written();
        assert!(written.contains("servers: []\n"), "{written}");
        assert_eq!(
            Configuration::read(&written)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            bare
        );
    }

    /// Verifies: REQ-TIME-176, REQ-TIME-182, REQ-TIME-183. Technique: partition, syntax. Oracle: specification.
    #[test]
    fn what_is_no_configuration_is_refused_with_its_cause() {
        for (text, said) in [
            ("servers: []\n", "is not what the time service reads"),
            (
                "epoch: 1\nport: 123\n",
                "is not what the time service reads",
            ),
            (
                "servers:\n  - name: -bad.example\nepoch: 1\n",
                "is neither a name nor an IPv4 address",
            ),
            (
                "servers:\n  - name: ''\nepoch: 1\n",
                "is neither a name nor an IPv4 address",
            ),
            (
                "servers:\n  - name: a.example\n  - name: A.Example\nepoch: 1\n",
                "is named twice",
            ),
            ("epoch: -1\n", "lies before 1970"),
            (
                "hypervisor: vmware\nepoch: 1\n",
                "is not what the time service reads",
            ),
        ] {
            let error = Configuration::read(text).expect_err(text);
            assert!(
                error.to_string().contains(said),
                "{text}: {}",
                atomos_error::said(&error)
            );
        }
        assert!(matches!(
            Configuration::read("epoch: -5\n"),
            Err(Error::Undated { epoch: -5 })
        ));
    }

    /// Verifies: REQ-TIME-66. Technique: partition. Oracle: specification.
    ///
    /// Partition of what a file could say of how a server is asked: a
    /// switch for the whole service (`nts`, `authentication`, `protocol`,
    /// `plain`), and one for a single server (`nts`, `protocol`, `port`,
    /// `key`), each written to turn NTS off -- every one refused as no field
    /// the service reads; and the fields there are, every one of them read,
    /// none of them saying how a server is asked: a list of servers by
    /// name, whether each is nearby, the hypervisor, the image's date. The
    /// destructuring names every field, so that a field added to either
    /// type fails to build until this test says what it is.
    #[test]
    fn no_field_of_the_file_turns_nts_off() {
        let server = "servers:\n  - name: ptbtime1.ptb.de\n";
        for (text, field) in [
            ("nts: false\nepoch: 1\n".to_owned(), "nts"),
            (
                "authentication: none\nepoch: 1\n".to_owned(),
                "authentication",
            ),
            ("protocol: ntp\nepoch: 1\n".to_owned(), "protocol"),
            ("plain: true\nepoch: 1\n".to_owned(), "plain"),
            (
                format!("{server}    nts: false\nepoch: 1\n"),
                "a server's nts",
            ),
            (
                format!("{server}    protocol: ntp\nepoch: 1\n"),
                "a server's protocol",
            ),
            (
                format!("{server}    port: 123\nepoch: 1\n"),
                "a server's port",
            ),
            (
                format!("{server}    key: 0123456789abcdef\nepoch: 1\n"),
                "a server's key",
            ),
        ] {
            let error = Configuration::read(&text).expect_err(field);
            assert!(
                matches!(error, Error::Unread(_)),
                "{field}: {}",
                atomos_error::said(&error)
            );
        }
        let Configuration {
            servers,
            hypervisor,
            epoch,
        } = Configuration::read(&format!(
            "{server}    nearby: true\nhypervisor: kvm\nepoch: 1\n"
        ))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let [
            Server {
                name,
                nearby,
                addresses,
            },
        ] = servers.as_slice()
        else {
            panic!("one server: {servers:?}");
        };
        assert_eq!(
            (name.as_str(), *nearby, hypervisor, epoch),
            ("ptbtime1.ptb.de", true, Some(Hypervisor::Kvm), 1)
        );
        // Where it is asked beside its name, never how.
        assert_eq!(addresses.len(), 0);
    }

    /// Verifies: REQ-TIME-177, REQ-TIME-183. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_name_too_long_or_with_a_wrong_letter_is_no_server() {
        let long = format!("{}.example", "a".repeat(64));
        let longer = format!("{}.example", vec!["a".repeat(60); 5].join("."));
        for name in [
            long.as_str(),
            longer.as_str(),
            "a_b.example",
            "a-.example",
            "a..b",
        ] {
            let text = format!("servers:\n  - name: {name}\nepoch: 1\n");
            assert!(
                matches!(Configuration::read(&text), Err(Error::Unnamed { .. })),
                "{name}"
            );
        }
    }

    /// Verifies: REQ-TIME-34, REQ-TIME-35, REQ-TIME-36. Technique: decision-table, boundary. Oracle: specification.
    #[test]
    fn two_servers_of_one_operator_are_one_vote() {
        let of = |names: &[&str]| Configuration {
            servers: names.iter().map(|name| server(name, false)).collect(),
            hypervisor: None,
            epoch: 0,
        };
        let list = suffixes();
        assert_eq!(of(&[]).quorum(&list), 0);
        assert_eq!(of(&["ptbtime1.ptb.de", "ptbtime4.ptb.de"]).quorum(&list), 1);
        assert_eq!(
            of(&["ptbtime1.ptb.de", "sth1.nts.netnod.se", "ntppool3.time.nl"]).quorum(&list),
            2
        );
        // A zone of the operator's own is the operator: one vote.
        assert_eq!(
            of(&["nts.netnod.se", "sth1.nts.netnod.se"]).quorum(&list),
            1
        );
        // Addresses are of no known operator, and never raise the count.
        assert_eq!(of(&["10.0.0.1", "10.0.0.2"]).quorum(&list), 0);
        assert_eq!(of(&["ptbtime1.ptb.de", "10.0.0.1"]).quorum(&list), 1);
        // Nor do a network's own names, however many.
        assert_eq!(of(&["ntp1.lan", "ntp2.lan"]).quorum(&list), 0);
        // Where no known operator is written, two of none known agree --
        // one where one is written; where one is, it is the quorum.
        for (names, unattributed, agreeing) in [
            (&["10.0.0.1", "10.0.0.2", "ntp1.lan"][..], 3, 2),
            (&["10.0.0.1"][..], 1, 1),
            (&[][..], 0, 0),
            (&["ptbtime1.ptb.de", "10.0.0.1", "10.0.0.2"][..], 2, 0),
        ] {
            assert_eq!(of(names).unattributed(&list), unattributed, "{names:?}");
            assert_eq!(of(names).unattributed_quorum(&list), agreeing, "{names:?}");
        }
        assert_eq!(
            of(&["a.home.arpa", "b.home.arpa", "ptbtime1.ptb.de"]).quorum(&list),
            1
        );
        assert_eq!(
            of(&["ptbtime1.ptb.de", "10.0.0.1", "ntp1.lan"]).operators(&list),
            ["ptb.de"]
        );
    }

    /// Verifies: REQ-TIME-35, REQ-TIME-184. Technique: partition. Oracle: specification.
    #[test]
    fn an_operator_is_the_registrable_domain_a_server_is_named_in() {
        let list = suffixes();
        let of = |name: &str| operator(name, &list);
        assert_eq!(of("ptbtime1.ptb.de").as_deref(), Some("ptb.de"));
        assert_eq!(of("sth2.nts.netnod.se").as_deref(), Some("netnod.se"));
        assert_eq!(of("nts.netnod.se").as_deref(), Some("netnod.se"));
        assert_eq!(of("ntppool4.time.nl").as_deref(), Some("time.nl"));
        assert_eq!(of("example.com").as_deref(), Some("example.com"));
        assert_eq!(of("ntp.example.co.uk").as_deref(), Some("example.co.uk"));
        // A public suffix, and an address, is nobody's.
        assert_eq!(of("co.uk"), None);
        assert_eq!(of("anything.ck"), None);
        assert_eq!(of("localhost"), None);
        assert_eq!(of("192.0.2.1"), None);
        // A network's own names, and the infrastructure domain's.
        assert_eq!(of("ntp.corp.internal"), None);
        assert_eq!(of("gw.home.arpa"), None);
        assert_eq!(of("1.2.0.192.in-addr.arpa"), None);
        // Written in capitals or not, one operator.
        assert_eq!(of("PTBtime4.PTB.de").as_deref(), Some("ptb.de"));
        let configuration = Configuration {
            servers: ["ptbtime1.PTB.de", "ptbtime4.ptb.DE"]
                .map(|name| Server {
                    name: name.to_owned(),
                    nearby: false,
                    addresses: Vec::new(),
                })
                .to_vec(),
            hypervisor: None,
            epoch: 0,
        };
        assert_eq!(configuration.quorum(&list), 1);
    }

    /// Verifies: REQ-TIME-278. Technique: partition, boundary. Oracle: specification.
    /// An address beside a server's name is one it can be asked at, written once, beside a name --
    /// each refusal naming the server, the address and why (the brief clockhints).
    #[test]
    fn an_address_beside_a_name_is_a_locator_written_once() {
        let beside = |name: &str, addresses: &[&str]| {
            let mut text = format!("servers:\n  - name: {name}\n    addresses:\n");
            for address in addresses {
                text.push_str("      - '");
                text.push_str(address);
                text.push_str("'\n");
            }
            text.push_str("epoch: 1\n");
            Configuration::read(&text)
        };
        let read = beside("clock.example.net", &["192.0.2.1", "2001:db8::1"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            read.servers[0].addresses,
            [
                "192.0.2.1".parse::<std::net::IpAddr>().expect("an address"),
                "2001:db8::1".parse().expect("an address"),
            ]
        );
        for (name, addresses, said) in [
            (
                "clock.example.net",
                &["127.0.0.1"][..],
                "no host is numbered so",
            ),
            (
                "clock.example.net",
                &["0.0.0.0"][..],
                "no host is numbered so",
            ),
            (
                "clock.example.net",
                &["ff02::1"][..],
                "no host is numbered so",
            ),
            (
                "clock.example.net",
                &["fe80::1"][..],
                "reached only with a zone",
            ),
            (
                "clock.example.net",
                &["192.0.2.1", "192.0.2.1"][..],
                "it is written twice",
            ),
            ("10.0.0.123", &["192.0.2.1"][..], "needs none beside it"),
        ] {
            let error = beside(name, addresses).expect_err(said);
            assert!(
                matches!(&error, Error::Unlocated { name: named, .. } if named == name),
                "{}",
                atomos_error::said(&error)
            );
            let text = error.to_string();
            assert!(text.contains(said), "{text}");
            assert!(text.contains(addresses[addresses.len() - 1]), "{text}");
        }
        // Not an address at all: no value of its type.
        assert!(matches!(
            beside("clock.example.net", &["clock.example.org"]),
            Err(Error::Unread(_))
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-176. Technique: property. Oracle: relation.
        #[test]
        fn any_written_server_list_reads_back(
            labels in proptest::collection::vec("[a-z][a-z0-9]{0,8}\\.[a-z]{2,6}", 0..6),
            nearby in proptest::collection::vec(proptest::bool::ANY, 6),
            located in proptest::collection::vec(proptest::num::u128::ANY, 6),
            epoch in 0_i64..4_000_000_000,
        ) {
            let mut servers: Vec<Server> = Vec::new();
            for (index, name) in labels.iter().enumerate() {
                let name = format!("s{index}.{name}");
                // Any address of IPv6's global unicast and IPv4's
                // documentation block, some servers with none.
                let six = std::net::Ipv6Addr::from_bits(
                    (0x2001_0db8_u128 << 96) | (located[index] >> 32),
                );
                let last = u32::try_from(located[index] & 0xff).expect("a byte");
                let four = std::net::Ipv4Addr::from_bits(0xc000_0200 | last);
                let addresses = match located[index] % 3 {
                    0 => Vec::new(),
                    1 => vec![four.into()],
                    _ => vec![four.into(), six.into()],
                };
                servers.push(Server { addresses, ..server(&name, nearby[index]) });
            }
            let configuration = Configuration { servers, hypervisor: None, epoch };
            let read = Configuration::read(&configuration.written());
            prop_assert_eq!(read.ok(), Some(configuration));
        }
    }
}

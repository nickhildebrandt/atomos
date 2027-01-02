// SPDX-License-Identifier: Apache-2.0

//! What the build tells the time service, in a file of its own, [`FILE`]:
//! the servers it keeps time from, whether it reads its hypervisor's clock,
//! the image's date, before which no clock is ever set, and -- where the
//! machine's own resolver forwards every name to the project's resolvers
//! over TLS -- those resolvers and the root they are proven against, which
//! it asks its servers' names of itself ([`NamesOverTls`]). Written by the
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
//!   - name: ptbtime4.ptb.de
//! hypervisor: kvm
//! epoch: 1765843200
//! names_over_tls:
//!   root: /usr/local/share/ca-certificates/atomos-instance.crt
//!   resolvers:
//!     - address: 192.168.10.1
//!       name: gw.lan.example.com
//! ```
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
use std::path::Path;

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
    /// The resolvers its servers' names are asked of over TLS, where the
    /// machine's own resolver forwards every name to them (decision 0207,
    /// "names over TLS"); none where it asks the machine's resolver.
    #[serde(default)]
    pub names_over_tls: Option<NamesOverTls>,
}

/// The resolvers the time service asks its servers' names of over TLS, on
/// port 853, itself (decision 0207, "names over TLS"): the project's that
/// the machine's own resolver forwards every name to, each under its name,
/// and the root they are proven against -- the project's, the one the
/// machine's resolver proves them by, never the machine's store of the
/// world's authorities.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamesOverTls {
    /// The file of the root they are proven against, an absolute path.
    pub root: String,
    /// The resolvers, in the order they are asked; one at least.
    pub resolvers: Vec<ResolverOverTls>,
}

/// A resolver asked over TLS.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolverOverTls {
    /// Its address, IPv4's or IPv6's.
    pub address: String,
    /// The name its certificate proves.
    pub name: String,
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

atomos_error::error! {
    /// Why a file is not the time service's.
    #[derive(Debug)]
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
        /// A date before 1970, which no image was built on.
        #[error("{FILE}: the image's date {epoch} lies before 1970")]
        Undated {
            /// The date written.
            epoch: i64,
        },
        /// Names over TLS of no resolver, or of a root that is no absolute
        /// path.
        #[error(
            "{FILE}: names over TLS need a resolver at least and a root by its absolute path, not \
             {root:?}"
        )]
        Unasked {
            /// The root written.
            root: String,
        },
        /// A resolver over TLS whose address is none, or whose name no
        /// certificate could prove.
        #[error(
            "{FILE}: the resolver {name:?} at {address:?} is no name and address a resolver over TLS \
             could have"
        )]
        Unresolving {
            /// The address written.
            address: String,
            /// The name written.
            name: String,
        },
    }
}

impl Configuration {
    /// The configuration `text` says.
    ///
    /// # Errors
    ///
    /// [`Error`]: the text is not atomos's YAML of this type, a server's
    /// name is none, a server is named twice, the date lies before 1970, or
    /// names over TLS name no resolver, a resolver no name and address one
    /// could have, or a root by no absolute path.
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
        }
        if configuration.epoch < 0 {
            return Err(Error::Undated {
                epoch: configuration.epoch,
            });
        }
        if let Some(names) = &configuration.names_over_tls {
            if names.resolvers.is_empty() || !Path::new(&names.root).is_absolute() {
                return Err(Error::Unasked {
                    root: names.root.clone(),
                });
            }
            for resolver in &names.resolvers {
                if resolver.address.parse::<IpAddr>().is_err()
                    || atomos_dns::name::host(&resolver.name).is_err()
                {
                    return Err(Error::Unresolving {
                        address: resolver.address.clone(),
                        name: resolver.name.clone(),
                    });
                }
            }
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
        }
        if let Some(hypervisor) = self.hypervisor {
            let _ = writeln!(out, "hypervisor: {}", hypervisor.word());
        }
        let _ = writeln!(out, "epoch: {}", self.epoch);
        if let Some(names) = &self.names_over_tls {
            let _ = writeln!(out, "names_over_tls:\n  root: {}", names.root);
            if names.resolvers.is_empty() {
                out.push_str("  resolvers: []\n");
            } else {
                out.push_str("  resolvers:\n");
            }
            for resolver in &names.resolvers {
                let _ = writeln!(
                    out,
                    "    - address: {}\n      name: {}",
                    resolver.address, resolver.name
                );
            }
        }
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

/// Whether `name` is a host name a server could have, or an IPv4 address:
/// as the configuration's `time.servers` takes them (Q-150), by DNS's one
/// reader of a host name's text ([`atomos_dns::name::host`]), which a key
/// exchange's answer is read by too. The file is the module's, which writes
/// each name in its relative form (`atomos_config`'s `Time::named`), so an
/// absolute one -- which the project's configuration and a key exchange's
/// answer take, its one final dot dropped -- is no name here.
fn server_name(name: &str) -> bool {
    name.parse::<std::net::Ipv4Addr>().is_ok() || atomos_dns::name::host(name).is_ok()
}

#[cfg(test)]
mod tests {
    use atomos_publicsuffix::SuffixList;
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{
        Configuration, Error, Hypervisor, NamesOverTls, ResolverOverTls, Server, operator,
    };

    /// The rules the tests' names end in, as the Public Suffix List writes
    /// them: `se`, `nl` and `at` with nothing under them, and suffixes deeper.
    fn suffixes() -> SuffixList {
        atomos_publicsuffix::read(
            "de\nse\nnl\nat\ncom\nuk\nco.uk\n*.ck\n!www.ck\narpa\nhome.arpa\nin-addr.arpa\n",
        )
        .expect("a list")
    }

    fn server(name: &str, nearby: bool) -> Server {
        Server {
            name: name.to_owned(),
            nearby,
        }
    }

    /// Verifies: REQ-TIME-176. Technique: partition. Oracle: relation.
    #[test]
    fn a_written_file_reads_back_as_itself() {
        let configuration = Configuration {
            servers: vec![
                server("gw.lan.example.com", true),
                server("ptbtime1.ptb.de", false),
                server("10.0.0.123", false),
            ],
            hypervisor: Some(Hypervisor::Kvm),
            epoch: 1_765_843_200,
            names_over_tls: None,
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
            names_over_tls: None,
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
            names_over_tls,
        } = Configuration::read(&format!(
            "{server}    nearby: true\nhypervisor: kvm\nepoch: 1\n{NAMES}"
        ))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let [Server { name, nearby }] = servers.as_slice() else {
            panic!("one server: {servers:?}");
        };
        assert_eq!(
            (name.as_str(), *nearby, hypervisor, epoch),
            ("ptbtime1.ptb.de", true, Some(Hypervisor::Kvm), 1)
        );
        // Where the names are asked, never how a server is: the root they
        // are proven by, and the resolvers asked over TLS.
        let Some(NamesOverTls { root, resolvers }) = names_over_tls else {
            panic!("names over TLS");
        };
        let [ResolverOverTls { address, name }] = resolvers.as_slice() else {
            panic!("one resolver: {resolvers:?}");
        };
        assert_eq!(
            (root.as_str(), address.as_str(), name.as_str()),
            (ROOT, "192.168.10.1", "gw.lan.example.com")
        );
        // Nor does a field beside them turn TLS off.
        let error = Configuration::read(&format!("epoch: 1\n{NAMES}  tls: false\n"))
            .expect_err("no such field");
        assert!(
            matches!(error, Error::Unread(_)),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// The project's root, where the trust module puts it.
    const ROOT: &str = "/usr/local/share/ca-certificates/atomos-instance.crt";

    /// Names over TLS of one resolver, as the file writes them.
    const NAMES: &str = "names_over_tls:\n  root: \
                         /usr/local/share/ca-certificates/atomos-instance.crt\n  resolvers:\n    - \
                         address: 192.168.10.1\n      name: gw.lan.example.com\n";

    /// Verifies: REQ-TIME-286. Technique: partition. Oracle: relation.
    ///
    /// The resolvers asked over TLS and their root, written as the build
    /// writes them, read back as themselves -- two resolvers, in their
    /// order; and a file without them reads as one that asks the machine's
    /// resolver.
    #[test]
    fn names_over_tls_written_read_back_as_themselves() {
        let configuration = Configuration {
            servers: vec![server("gw.lan.example.com", true)],
            hypervisor: None,
            epoch: 1_765_843_200,
            names_over_tls: Some(NamesOverTls {
                root: ROOT.to_owned(),
                resolvers: [
                    ("192.168.10.1", "gw.lan.example.com"),
                    ("10.0.0.1", "gw.wan.example.com"),
                ]
                .map(|(address, name)| ResolverOverTls {
                    address: address.to_owned(),
                    name: name.to_owned(),
                })
                .to_vec(),
            }),
        };
        let written = configuration.written();
        assert!(
            written.ends_with(
                "names_over_tls:\n  root: /usr/local/share/ca-certificates/atomos-instance.crt\n  \
                 resolvers:\n    - address: 192.168.10.1\n      name: gw.lan.example.com\n    - \
                 address: 10.0.0.1\n      name: gw.wan.example.com\n"
            ),
            "{written}"
        );
        assert_eq!(
            Configuration::read(&written)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            configuration
        );
        let read = Configuration::read(&format!("epoch: 1\n{NAMES}"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            read.names_over_tls.map(|names| names.resolvers.len()),
            Some(1)
        );
        assert_eq!(
            Configuration::read("epoch: 1\n")
                .expect("a file")
                .names_over_tls,
            None
        );
    }

    /// Verifies: REQ-TIME-286. Technique: partition, syntax. Oracle: specification.
    ///
    /// Names over TLS that could ask nobody, or under no root: no resolver,
    /// a root by a relative path, an address that is none, a name no
    /// certificate could prove -- each refused, naming what was written.
    #[test]
    fn names_over_tls_of_nobody_or_under_no_root_are_refused() {
        let names = |root: &str, resolvers: &str| {
            format!("epoch: 1\nnames_over_tls:\n  root: {root}\n  resolvers:{resolvers}")
        };
        let one =
            |address: &str, name: &str| format!("\n    - address: {address}\n      name: {name}\n");
        for (text, unasked) in [
            (names(ROOT, " []\n"), true),
            (
                names(
                    "atomos-instance.crt",
                    &one("192.168.10.1", "gw.example.com"),
                ),
                true,
            ),
            (names(ROOT, &one("192.168.10.300", "gw.example.com")), false),
            (names(ROOT, &one("gw.example.com", "gw.example.com")), false),
            (names(ROOT, &one("192.168.10.1", "gw_1.example.com")), false),
        ] {
            let error = Configuration::read(&text).expect_err(&text);
            assert_eq!(
                (
                    matches!(error, Error::Unasked { .. }),
                    matches!(error, Error::Unresolving { .. })
                ),
                (unasked, !unasked),
                "{text}: {}",
                atomos_error::said(&error)
            );
            assert!(
                error.to_string().starts_with(super::FILE),
                "{}",
                atomos_error::said(&error)
            );
        }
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
            names_over_tls: None,
        };
        let list = suffixes();
        assert_eq!(of(&[]).quorum(&list), 0);
        assert_eq!(of(&["ptbtime1.ptb.de", "ptbtime4.ptb.de"]).quorum(&list), 1);
        assert_eq!(
            of(&[
                "ptbtime1.ptb.de",
                "sth1.nts.netnod.se",
                "bevtime1.metrologie.at"
            ])
            .quorum(&list),
            2
        );
        // The five operators atomos recommends (decision 0207): at least two
        // of them must agree, and more than half of those that answer.
        let recommended = of(&[
            "ptbtime1.ptb.de",
            "ptbtime4.ptb.de",
            "sth1.nts.netnod.se",
            "gbg1.nts.netnod.se",
            "bevtime1.metrologie.at",
            "bevtime2.metrologie.at",
            "ntppool3.time.nl",
            "ntppool4.time.nl",
            "time.cloudflare.com",
        ]);
        assert_eq!(
            recommended.operators(&list),
            [
                "cloudflare.com",
                "metrologie.at",
                "netnod.se",
                "ptb.de",
                "time.nl"
            ]
        );
        assert_eq!(recommended.quorum(&list), 2);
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
        assert_eq!(of("gbg1.nts.netnod.se").as_deref(), Some("netnod.se"));
        assert_eq!(of("nts.netnod.se").as_deref(), Some("netnod.se"));
        assert_eq!(
            of("bevtime2.metrologie.at").as_deref(),
            Some("metrologie.at")
        );
        assert_eq!(of("time.cloudflare.com").as_deref(), Some("cloudflare.com"));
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
                })
                .to_vec(),
            hypervisor: None,
            epoch: 0,
            names_over_tls: None,
        };
        assert_eq!(configuration.quorum(&list), 1);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-176. Technique: property. Oracle: relation.
        #[test]
        fn any_written_server_list_reads_back(
            labels in proptest::collection::vec("[a-z][a-z0-9]{0,8}\\.[a-z]{2,6}", 0..6),
            nearby in proptest::collection::vec(proptest::bool::ANY, 6),
            epoch in 0_i64..4_000_000_000,
        ) {
            let mut servers: Vec<Server> = Vec::new();
            for (index, name) in labels.iter().enumerate() {
                let name = format!("s{index}.{name}");
                servers.push(server(&name, nearby[index]));
            }
            let configuration = Configuration {
                servers,
                hypervisor: None,
                epoch,
                names_over_tls: None,
            };
            let read = Configuration::read(&configuration.written());
            prop_assert_eq!(read.ok(), Some(configuration));
        }
    }
}

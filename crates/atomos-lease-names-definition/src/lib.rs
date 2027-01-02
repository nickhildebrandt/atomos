// SPDX-License-Identifier: Apache-2.0

//! What a network's leases may be named (decision 0076): the file the build
//! writes for each network this machine hands addresses out on,
//! `/etc/atomos/lease-names/<network>.conf` ([`file()`]), written by
//! [`written`] and read back by [`read`] alone -- one format, one writer,
//! one reader.
//!
//! A line each, its words apart by single spaces; a line that begins with
//! `#` is a comment, and an empty line nothing:
//!
//! - `network <id> <first address> <prefix length> <domain>`, first and
//!   once: Kea's number of the network's subnet, the subnet, and the domain
//!   its leases are named under -- one label, qualified with it;
//! - `refused <label>`: a label no lease there is named by;
//! - `taken <name>`: a name the network publishes already;
//! - `reserved <name> <hardware address>|-`: the name of a machine of the
//!   project that takes its address there by DHCP, given to the lease of
//!   that hardware address alone -- to none, written `-`, where it is not
//!   known;
//! - `alias <name> <name>...`, after the `reserved` line of the first name:
//!   the names that lease is answered by besides.
//!
//! A file is read whole or not at all: a line of no form above, or a form
//! with a word that is not what it says, is refused at its number, and the
//! network's leases are named by nothing it said.
//!
//! The definition of the file alone, beside the program that reads it
//! (`atomos-lease-names`), as `atomos-ingress-definition` stands beside the
//! ingress program: the configuration and the build, which write the file,
//! link this crate and none of the program -- neither its watch of Kea's
//! directory nor the ingress program's loader beneath it.
//!
//! ```
//! use atomos_lease_names_definition::{read, written};
//!
//! let office = read(
//!     "network 7 192.168.10.0 24 lan.example.com\n\
//!      refused wpad\n\
//!      taken gw.lan.example.com\n",
//! )?;
//! assert!(office.holds([192, 168, 10, 100].into()));
//! assert_eq!(read(&written(&office))?, office);
//! assert!(read("network 7 192.168.10.0 24 lan.example.com\nhosted gw\n").is_err());
//! # Ok::<(), atomos_lease_names_definition::Error>(())
//! ```

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use atomos_dns::name::Name;
use atomos_ingress_definition::leases::Hardware;

/// Where every network's file is.
pub const DIRECTORY: &str = "/etc/atomos/lease-names";

/// The file of `network`'s names in `directory`.
#[must_use]
pub fn file(directory: &Path, network: &str) -> PathBuf {
    directory.join(format!("{network}.conf"))
}

/// What one network's leases may be named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Names {
    /// Kea's number of the network's subnet, which a lease names it by.
    pub id: u32,
    /// The subnet's first address.
    pub first: Ipv4Addr,
    /// The subnet's prefix length, 0 to 32.
    pub length: u8,
    /// The domain a lease's name is under.
    pub domain: Name,
    /// The labels no lease is named by.
    pub refused: Vec<String>,
    /// The names the network publishes already.
    pub taken: Vec<Name>,
    /// The machines of the project that take their address here by DHCP.
    pub members: Vec<Member>,
}

/// A machine of the project that takes its address on the network by DHCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its name, under the network's domain.
    pub name: Name,
    /// The hardware address its name is given to; none where nobody's is.
    pub hardware: Option<Hardware>,
    /// The names its lease is answered by besides.
    pub aliases: Vec<Name>,
}

impl Names {
    /// Whether `address` is in the network's subnet.
    #[must_use]
    pub fn holds(&self, address: Ipv4Addr) -> bool {
        let mask = u32::MAX
            .checked_shl(32 - u32::from(self.length))
            .unwrap_or(0);
        u32::from(address) & mask == u32::from(self.first) & mask
    }
}

/// `names` as the file holds it, each kind of line after a comment that
/// says what it is.
#[must_use]
pub fn written(names: &Names) -> String {
    let mut out = format!(
        "# The network: Kea's number for it, its first address and its prefix's\n\
         # length, and the domain a lease's name is under -- one label, qualified\n\
         # with it.\n\
         network {} {} {} {}\n\
         # A label no lease here is named by: what a client finds a proxy's\n\
         # configuration by unasked, and the loopback's name.\n",
        names.id, names.first, names.length, names.domain
    );
    for label in &names.refused {
        let _ = writeln!(out, "refused {label}");
    }
    out.push_str("# A name the network publishes already, which no lease takes.\n");
    for name in &names.taken {
        let _ = writeln!(out, "taken {name}");
    }
    if !names.members.is_empty() {
        out.push_str(
            "# A machine of the project that takes its address here: its name, given\n\
             # to the lease of its hardware address alone -- to none, where that is\n\
             # not known (-) -- and the names that lease is answered by besides.\n",
        );
    }
    for member in &names.members {
        let _ = writeln!(
            out,
            "reserved {} {}",
            member.name,
            member.hardware.as_ref().map_or_else(
                || "-".to_owned(),
                atomos_ingress_definition::leases::written
            )
        );
        if !member.aliases.is_empty() {
            let aliases: Vec<String> = member.aliases.iter().map(Name::to_string).collect();
            let _ = writeln!(out, "alias {} {}", member.name, aliases.join(" "));
        }
    }
    out
}

atomos_error::error! {
    /// Why a file of names does not read, and at which line.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// No `network` line before the first other one.
        #[error("line {line}: its first line is no `network <id> <address> <length> <domain>`")]
        NoNetwork {
            /// The line, counted from one.
            line: usize,
        },
        /// The file holds no `network` line at all.
        #[error("it names no network")]
        Empty,
        /// A second `network` line.
        #[error("line {line}: a second network")]
        SecondNetwork {
            /// The line, counted from one.
            line: usize,
        },
        /// A line of no form the file holds.
        #[error("line {line}: no line a file of names holds")]
        Unknown {
            /// The line, counted from one.
            line: usize,
        },
        /// A word that is not what its place says.
        #[error("line {line}: {word:?} is no {what}")]
        Word {
            /// The line, counted from one.
            line: usize,
            /// The word, as written.
            word: String,
            /// What it was to be.
            what: &'static str,
        },
        /// An `alias` line that follows no `reserved` line of its name.
        #[error("line {line}: aliases of {name}, which the line before reserves for nobody")]
        Unreserved {
            /// The line, counted from one.
            line: usize,
            /// The name.
            name: String,
        },
    }
}

/// `text`, a file of names, read.
///
/// # Errors
///
/// [`Error`], at the first line that does not read.
pub fn read(text: &str) -> Result<Names, Error> {
    let mut names: Option<Names> = None;
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split(' ').collect();
        let word = |at: usize, what: &'static str| Error::Word {
            line: number,
            word: words.get(at).copied().unwrap_or_default().to_owned(),
            what,
        };
        let Some(read) = names.as_mut() else {
            let ["network", id, first, length, domain] = words.as_slice() else {
                return Err(Error::NoNetwork { line: number });
            };
            names = Some(Names {
                id: id.parse().map_err(|_| word(1, "subnet's number"))?,
                first: first.parse().map_err(|_| word(2, "IPv4 address"))?,
                length: length
                    .parse()
                    .ok()
                    .filter(|length| *length <= 32)
                    .ok_or_else(|| word(3, "prefix length"))?,
                domain: name(domain).ok_or_else(|| word(4, "domain"))?,
                refused: Vec::new(),
                taken: Vec::new(),
                members: Vec::new(),
            });
            continue;
        };
        match words.as_slice() {
            ["network", ..] => return Err(Error::SecondNetwork { line: number }),
            ["refused", label] => {
                if !self::label(label) {
                    return Err(word(1, "label"));
                }
                read.refused.push((*label).to_owned());
            }
            ["taken", taken] => read.taken.push(name(taken).ok_or_else(|| word(1, "name"))?),
            ["reserved", reserved, card] => read.members.push(Member {
                name: name(reserved).ok_or_else(|| word(1, "name"))?,
                hardware: match *card {
                    "-" => None,
                    card => Some(
                        atomos_ingress_definition::leases::hardware(card)
                            .filter(|_| card == card.to_ascii_lowercase())
                            .ok_or_else(|| word(2, "hardware address"))?,
                    ),
                },
                aliases: Vec::new(),
            }),
            ["alias", owner, aliases @ ..] if !aliases.is_empty() => {
                let owner = name(owner).ok_or_else(|| word(1, "name"))?;
                let Some(member) = read
                    .members
                    .last_mut()
                    .filter(|member| member.name == owner && member.aliases.is_empty())
                else {
                    return Err(Error::Unreserved {
                        line: number,
                        name: owner.to_string(),
                    });
                };
                for (at, alias) in aliases.iter().enumerate() {
                    member
                        .aliases
                        .push(name(alias).ok_or_else(|| word(at + 2, "name"))?);
                }
            }
            _ => return Err(Error::Unknown { line: number }),
        }
    }
    names.ok_or(Error::Empty)
}

/// Whether `label` is one a host may be named by (RFC 1123 section 2.1):
/// one to 63 lower-case letters, digits and hyphens, neither first nor
/// last a hyphen.
#[must_use]
pub fn label(label: &str) -> bool {
    (1..=atomos_dns::name::LONGEST_LABEL).contains(&label.len())
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// `text` as a name of host labels ([`label`]), one or more, without a
/// final dot; none for anything else.
fn name(text: &str) -> Option<Name> {
    if !text.split('.').all(self::label) {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use proptest::prelude::*;

    use super::{Error, Member, Names, label, read, written};

    fn named(text: &str) -> atomos_dns::name::Name {
        text.parse()
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    }

    /// A network's names, as a router of the office writes them.
    fn office() -> Names {
        Names {
            id: 3_232_238_080,
            first: Ipv4Addr::new(192, 168, 10, 0),
            length: 24,
            domain: named("lan.office.example.com"),
            refused: vec!["wpad".to_owned(), "isatap".to_owned()],
            taken: vec![named("gw.lan.office.example.com")],
            members: vec![
                Member {
                    name: named("desk.lan.office.example.com"),
                    hardware: Some([2, 0, 0, 0, 0, 10]),
                    aliases: vec![named("desk.office.example.com")],
                },
                Member {
                    name: named("files.lan.office.example.com"),
                    hardware: None,
                    aliases: Vec::new(),
                },
            ],
        }
    }

    #[test]
    fn a_file_is_written_with_a_comment_before_each_kind_of_line() {
        assert_eq!(
            written(&office()),
            "# The network: Kea's number for it, its first address and its prefix's\n\
             # length, and the domain a lease's name is under -- one label, qualified\n\
             # with it.\n\
             network 3232238080 192.168.10.0 24 lan.office.example.com\n\
             # A label no lease here is named by: what a client finds a proxy's\n\
             # configuration by unasked, and the loopback's name.\n\
             refused wpad\n\
             refused isatap\n\
             # A name the network publishes already, which no lease takes.\n\
             taken gw.lan.office.example.com\n\
             # A machine of the project that takes its address here: its name, given\n\
             # to the lease of its hardware address alone -- to none, where that is\n\
             # not known (-) -- and the names that lease is answered by besides.\n\
             reserved desk.lan.office.example.com 02:00:00:00:00:0a\n\
             alias desk.lan.office.example.com desk.office.example.com\n\
             reserved files.lan.office.example.com -\n"
        );
        let alone = Names {
            members: Vec::new(),
            ..office()
        };
        assert!(written(&alone).ends_with("taken gw.lan.office.example.com\n"));
    }

    #[test]
    fn a_file_reads_back_as_it_was_written_whatever_comments_stand_before_it() {
        let text = format!("# Written by atomos.\n\n{}", written(&office()));
        assert_eq!(read(&text), Ok(office()));
    }

    #[test]
    fn a_line_that_does_not_read_is_refused_at_its_number() {
        let network = "network 1 192.168.10.0 24 lan.example.com\n";
        for (text, error) in [
            ("", Error::Empty),
            ("# nothing\n", Error::Empty),
            ("refused wpad\n", Error::NoNetwork { line: 1 }),
            ("network 1 192.168.10.0 24\n", Error::NoNetwork { line: 1 }),
            (
                &format!("{network}{network}"),
                Error::SecondNetwork { line: 2 },
            ),
            (
                &format!("{network}given wpad\n"),
                Error::Unknown { line: 2 },
            ),
            (
                &format!("{network}refused  wpad\n"),
                Error::Unknown { line: 2 },
            ),
            (
                &format!("{network}alias a.lan.example.com b.example.com\n"),
                Error::Unreserved {
                    line: 2,
                    name: "a.lan.example.com".to_owned(),
                },
            ),
            (
                &format!(
                    "{network}reserved a.lan.example.com -\nalias a.lan.example.com \
                     b.example.com\nalias a.lan.example.com c.example.com\n"
                ),
                Error::Unreserved {
                    line: 4,
                    name: "a.lan.example.com".to_owned(),
                },
            ),
            (
                &format!("{network}alias a.lan.example.com\n"),
                Error::Unknown { line: 2 },
            ),
        ] {
            assert_eq!(read(text), Err(error), "{text:?}");
        }
    }

    #[test]
    fn each_word_is_held_to_what_its_place_says() {
        let network = "network 1 192.168.10.0 24 lan.example.com\n";
        for (text, word, what) in [
            (
                "network one 192.168.10.0 24 lan.example.com",
                "one",
                "subnet's number",
            ),
            (
                "network 1 192.168.10 24 lan.example.com",
                "192.168.10",
                "IPv4 address",
            ),
            (
                "network 1 192.168.10.0 33 lan.example.com",
                "33",
                "prefix length",
            ),
            (
                "network 1 192.168.10.0 24 lan.example.com.",
                "lan.example.com.",
                "domain",
            ),
            (
                "network 1 192.168.10.0 24 Lan.example.com",
                "Lan.example.com",
                "domain",
            ),
            (&format!("{network}refused -wpad"), "-wpad", "label"),
            (&format!("{network}refused wpad-"), "wpad-", "label"),
            (&format!("{network}refused a.b"), "a.b", "label"),
            (&format!("{network}taken a..b"), "a..b", "name"),
            (&format!("{network}reserved a_b -"), "a_b", "name"),
            (
                &format!("{network}reserved a 02:00:00:00:00"),
                "02:00:00:00:00",
                "hardware address",
            ),
            (
                &format!("{network}reserved a 02:00:00:00:00:0A"),
                "02:00:00:00:00:0A",
                "hardware address",
            ),
            (&format!("{network}alias a_b c"), "a_b", "name"),
            (
                &format!("{network}reserved a -\nalias a b c$"),
                "c$",
                "name",
            ),
        ] {
            let line = text.lines().count();
            assert_eq!(
                read(text),
                Err(Error::Word {
                    line,
                    word: word.to_owned(),
                    what,
                }),
                "{text:?}"
            );
        }
        let longest = "a".repeat(63);
        assert!(label(&longest));
        assert!(!label(&format!("{longest}a")));
        assert!(!label(""));
        assert!(label("a-1"));
    }

    #[test]
    fn a_network_holds_the_addresses_of_its_subnet_alone() {
        let names = office();
        assert!(names.holds(Ipv4Addr::new(192, 168, 10, 0)));
        assert!(names.holds(Ipv4Addr::new(192, 168, 10, 255)));
        assert!(!names.holds(Ipv4Addr::new(192, 168, 11, 0)));
        assert!(!names.holds(Ipv4Addr::new(192, 168, 9, 255)));
        let everything = Names {
            length: 0,
            ..office()
        };
        assert!(everything.holds(Ipv4Addr::new(10, 0, 0, 1)));
        let one = Names {
            length: 32,
            first: Ipv4Addr::new(192, 168, 10, 7),
            ..office()
        };
        assert!(one.holds(Ipv4Addr::new(192, 168, 10, 7)));
        assert!(!one.holds(Ipv4Addr::new(192, 168, 10, 6)));
    }

    /// A host label: a letter or a digit, then letters, digits and hyphens.
    fn labels() -> impl Strategy<Value = String> {
        "[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?"
    }

    fn names() -> impl Strategy<Value = Names> {
        (
            any::<u32>(),
            any::<u32>(),
            0_u8..=32,
            proptest::collection::vec(labels(), 1..4),
            proptest::collection::vec(labels(), 0..4),
            proptest::collection::vec(labels(), 0..4),
            proptest::collection::vec(
                (
                    labels(),
                    proptest::option::of(any::<[u8; 6]>()),
                    proptest::collection::vec(labels(), 0..3),
                ),
                0..4,
            ),
        )
            .prop_map(|(id, first, length, domain, refused, taken, members)| {
                let domain = named(&domain.join("."));
                let under = |label: &str| named(&format!("{label}.{domain}"));
                Names {
                    id,
                    first: Ipv4Addr::from(first),
                    length,
                    domain: domain.clone(),
                    refused,
                    taken: taken.iter().map(|label| under(label)).collect(),
                    members: members
                        .into_iter()
                        .map(|(name, hardware, aliases)| Member {
                            name: under(&name),
                            hardware,
                            aliases: aliases.iter().map(|alias| named(alias)).collect(),
                        })
                        .collect(),
                }
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn whatever_is_written_reads_back_as_it_was(names in names()) {
            prop_assert_eq!(read(&written(&names)), Ok(names));
        }

        #[test]
        fn the_reader_takes_any_input_without_a_panic(text in "\\PC{0,300}") {
            let _ = read(&text);
            let _ = read(&format!("network 1 10.0.0.0 8 lan.example.com\n{text}"));
        }
    }
}

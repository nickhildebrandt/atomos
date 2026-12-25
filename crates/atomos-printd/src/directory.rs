// SPDX-License-Identifier: Apache-2.0

//! The printers the service serves and who may print to each: two files
//! the service reads and never writes, in a directory of root's own
//! ([`DIRECTORY`]) that the service's unit reads and cannot change --
//! never its own state directory, where a service that owns the directory
//! could put a link in the place of an absent file for root to write
//! through.
//!
//! - **The printers** ([`PRINTERS`]) are named by the configuration (the
//!   owner, D-20261224-1340-2: "The configuration says where each is");
//!   until the configuration names them (the study 00-printserver), the
//!   file is a stand-in written by hand: one line a printer, its name on this machine -- the queue a caller
//!   names --, how it is reached ([`Transport`]): its `ipps` URI, which
//!   names it, and the key confirmed for it, which TLS takes it by and by
//!   nothing else (decision 0249); one of them may be marked the default.
//!   Printers are not searched for: a printer is fixed infrastructure the
//!   configuration names (the owner, 2026-12-24), its address names it and
//!   its key proves it. An `ipp` URI is refused, saying why: printing is
//!   over IPPS alone.
//! - **The print rights** ([`RIGHTS`]) are `print.permission`'s (Q-366,
//!   roadmap M12.5): one line a right, the printer's name and an account
//!   that may print to it. No line, no right: a caller the file does not
//!   name for a printer is refused it.
//!
//! Each file is read whole at each use, so that a change is taken by the
//! next request, and refused whole where a line does not read: a printer
//! or a right the service cannot be sure of is none, and no printer is
//! served until the file reads again.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr as _;

use atomos_cryptography::tls::Fingerprint;
use atomos_ipp::client::{self, Uri};

/// The directory the two files lie in: root's, read-only to the service's
/// unit (its `ConfigurationDirectory=`), never the service's own.
pub const DIRECTORY: &str = "/etc/atomos-printd";

/// Where the printers are handed to the machine.
pub const PRINTERS: &str = "/etc/atomos-printd/printers";

/// Where the print rights are handed to the machine.
pub const RIGHTS: &str = "/etc/atomos-printd/rights";

/// The most printers the service serves.
pub const MOST_PRINTERS: usize = 256;

/// The most rights the service reads.
pub const MOST_RIGHTS: usize = 16_384;

/// The longest printer's name, as CUPS bounds a queue's (127 bytes).
pub const LONGEST_NAME: usize = 127;

/// The word that marks the default printer.
const DEFAULT: &str = "default";

/// How a printer of the directory is reached: the one type the queue and
/// the jobs go through, whatever carries a job to the printer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    /// IPPS to the address its URI names, a name resolved as the printer
    /// is asked (decision 0249).
    Ipps(Uri),
}

impl std::fmt::Display for Transport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ipps(uri) => uri.fmt(formatter),
        }
    }
}

/// A printer of the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its name on this machine: the queue a caller names.
    pub name: String,
    /// How it is reached.
    pub transport: Transport,
    /// The key confirmed for it.
    pub key: Fingerprint,
    /// Whether it is the machine's default printer.
    pub default: bool,
}

impl Entry {
    /// Whether it is reached where `transport` reaches: the same host, port
    /// and path, however its URI spells them -- a name in any case, as DNS
    /// compares names (RFC 4343).
    fn reaches_as(&self, transport: &Transport) -> bool {
        match (&self.transport, transport) {
            (Transport::Ipps(own), Transport::Ipps(other)) => {
                own.https().eq_ignore_ascii_case(&other.https()) && own.path() == other.path()
            }
        }
    }
}

/// The directory's printers, in the order the file names them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Printers(Vec<Entry>);

impl Printers {
    /// The printers `input` names: one line each, its name, its `ipps` URI
    /// and its key (`SHA256:` and the digest in unpadded base64), and
    /// `default` after them on one line at most:
    /// `office ipps://10.231.0.20:631/ipp/print SHA256:... default`.
    ///
    /// # Errors
    ///
    /// [`Malformed`] at the first line that is not so -- an `ipp` URI among
    /// them, or one the IPP client refuses ([`Uri::read`]) -- a name or an
    /// address named twice, a second default, or a printer past
    /// [`MOST_PRINTERS`].
    pub fn read(input: &str) -> Result<Self, Malformed> {
        let mut entries: Vec<Entry> = Vec::new();
        for (index, line) in input.lines().enumerate() {
            let refused = |why| Malformed {
                file: "printers",
                line: index + 1,
                why,
            };
            let words: Vec<&str> = line.split(' ').collect();
            let (name, uri, key, default) = match words.as_slice() {
                [name, uri, key] => (*name, *uri, *key, false),
                [name, uri, key, DEFAULT] => (*name, *uri, *key, true),
                _ => {
                    return Err(refused(
                        "not a name, an ipps URI and a key, and `default` at most",
                    ));
                }
            };
            if !is_name(name) {
                return Err(refused("no printer's name"));
            }
            let uri = Uri::read(uri).map_err(|error| match error {
                client::Error::Unencrypted { .. } => refused(
                    "an ipp URI, which is reached without TLS: printing is over IPPS alone, so a \
                     printer is named by its ipps URI",
                ),
                _ => refused(
                    "no ipps URI of a printer: its host a name, an IPv4 address or an IPv6 \
                     address in brackets, a port of 1 to 65535 where it names one, and no user, \
                     query or fragment",
                ),
            })?;
            let key = Fingerprint::from_str(key).map_err(|_| refused("no key's fingerprint"))?;
            if entries.iter().any(|entry| entry.name == name) {
                return Err(refused("a printer's name named twice"));
            }
            let transport = Transport::Ipps(uri);
            if entries.iter().any(|entry| entry.reaches_as(&transport)) {
                return Err(refused("a printer's address named twice"));
            }
            if default && entries.iter().any(|entry| entry.default) {
                return Err(refused("a second default"));
            }
            if entries.len() == MOST_PRINTERS {
                return Err(refused("more printers than the service serves"));
            }
            entries.push(Entry {
                name: name.to_owned(),
                transport,
                key,
                default,
            });
        }
        Ok(Self(entries))
    }

    /// Every printer.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.0
    }

    /// The printer of `name`.
    #[must_use]
    pub fn named(&self, name: &str) -> Option<&Entry> {
        self.0.iter().find(|entry| entry.name == name)
    }

    /// The default printer, where one is marked.
    #[must_use]
    pub fn default_printer(&self) -> Option<&Entry> {
        self.0.iter().find(|entry| entry.default)
    }
}

/// The print rights: the accounts that may print to each printer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rights(BTreeMap<String, BTreeSet<String>>);

impl Rights {
    /// The rights `input` names: one line each, a printer's name and an
    /// account's.
    ///
    /// # Errors
    ///
    /// [`Malformed`] at the first line that is not so, or a right past
    /// [`MOST_RIGHTS`]. A right named twice is one right.
    pub fn read(input: &str) -> Result<Self, Malformed> {
        let mut rights: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (index, line) in input.lines().enumerate() {
            let refused = |why| Malformed {
                file: "print rights",
                line: index + 1,
                why,
            };
            if index == MOST_RIGHTS {
                return Err(refused("more rights than the service reads"));
            }
            let Some((printer, account)) = line.split_once(' ') else {
                return Err(refused("not a printer's name and an account's"));
            };
            if !is_name(printer) {
                return Err(refused("no printer's name"));
            }
            if !atomos_peer::accounts::is_name(account) {
                return Err(refused("no account's name"));
            }
            rights
                .entry(printer.to_owned())
                .or_default()
                .insert(account.to_owned());
        }
        Ok(Self(rights))
    }

    /// Whether `account` may print to the printer `printer`.
    #[must_use]
    pub fn may_print(&self, account: &str, printer: &str) -> bool {
        self.0
            .get(printer)
            .is_some_and(|accounts| accounts.contains(account))
    }
}

/// A file of the directory that does not read: which, the line counted
/// from one, and what is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line} of the {file}: {why}")]
pub struct Malformed {
    /// Which file: `printers` or `print rights`.
    pub file: &'static str,
    /// The line.
    pub line: usize,
    /// What is wrong with it.
    pub why: &'static str,
}

/// Whether `name` is a printer's: 1 to [`LONGEST_NAME`] ASCII letters,
/// digits, `-` and `_`, as CUPS names a queue and a URI's path segment
/// holds it unescaped.
#[must_use]
pub fn is_name(name: &str) -> bool {
    (1..=LONGEST_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{
        DIRECTORY, LONGEST_NAME, MOST_PRINTERS, MOST_RIGHTS, Malformed, PRINTERS, Printers, RIGHTS,
        Rights, Transport, is_name,
    };

    /// Verifies: the review of 2026-12-24 (finding 1; the coordinator: a
    /// directory of root's, read-only to the unit, never the service's
    /// own). Technique: specification -- the two files' places. Oracle:
    /// the directory the unit names root's (`ConfigurationDirectory=`,
    /// under `/etc`), apart from the service's state (`/var/lib`).
    #[test]
    fn the_two_files_lie_in_root_s_directory_and_not_the_service_s_state() {
        assert_eq!(DIRECTORY, "/etc/atomos-printd");
        for file in [PRINTERS, RIGHTS] {
            let parent = std::path::Path::new(file).parent();
            assert_eq!(parent, Some(std::path::Path::new(DIRECTORY)), "{file}");
            assert!(!file.starts_with("/var/lib/"), "{file}");
        }
    }

    /// A key's fingerprint as the directory writes one.
    const KEY: &str = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";

    /// The address of a printer.
    const URI: &str = "ipps://10.231.0.20:631/ipp/print";

    /// Verifies: Q-487 and the owner's word of 2026-12-24 (the device
    /// directory's printers, each by its name, its ipps URI and its key,
    /// one the default; printers are not searched for). Technique:
    /// equivalence partitioning -- an address, a name. Oracle: the entries
    /// the lines name.
    #[test]
    fn the_directory_s_printers_are_read_in_order_one_the_default() {
        let read = Printers::read(&format!(
            "office {URI} {KEY}\nlab-2 ipps://lab-2.example.lan/ipp/print {KEY} default\n"
        ))
        .expect("read");
        let names: Vec<&str> = read
            .entries()
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(names, ["office", "lab-2"]);
        assert_eq!(
            read.named("office")
                .map(|entry| entry.transport.to_string()),
            Some(URI.to_owned())
        );
        let Some(Transport::Ipps(lab)) = read.named("lab-2").map(|entry| &entry.transport) else {
            panic!("lab-2 is reached over IPPS");
        };
        assert_eq!(lab.https(), "https://lab-2.example.lan:631/ipp/print");
        assert_eq!(
            read.named("office").map(|entry| entry.key.to_string()),
            Some(KEY.to_owned())
        );
        assert_eq!(
            read.default_printer().map(|entry| entry.name.as_str()),
            Some("lab-2")
        );
        assert_eq!(read.named("nowhere"), None);
        assert_eq!(Printers::read("").expect("read").entries(), []);
        assert_eq!(Printers::read("").expect("read").default_printer(), None);
    }

    /// Verifies: Q-487 and decision 0249 (a printer the service cannot be
    /// sure of is none: the file refused whole at its first wrong line).
    /// Technique: error guessing, one wrong line each. Oracle: the line
    /// and the reason.
    #[test]
    fn a_line_of_the_printers_that_does_not_read_refuses_the_file() {
        let office = format!("office {URI} {KEY}");
        let shape = "not a name, an ipps URI and a key, and `default` at most";
        for (text, line, why) in [
            (format!("{office} extra"), 1, shape),
            ("office".to_owned(), 1, shape),
            (format!("off/ice {URI} {KEY}"), 1, "no printer's name"),
            (
                format!("office {URI} SHA256:short"),
                1,
                "no key's fingerprint",
            ),
            (
                format!("{office}\n{office}"),
                2,
                "a printer's name named twice",
            ),
            // The same printer, however its URI spells its address.
            (
                format!("{office}\nlab IPPS://10.231.0.20/ipp/print {KEY}"),
                2,
                "a printer's address named twice",
            ),
            // A name, in any case: DNS compares names regardless of it.
            (
                format!(
                    "office ipps://printer.example/ipp/print {KEY}\n\
                     lab ipps://Printer.EXAMPLE/ipp/print {KEY}"
                ),
                2,
                "a printer's address named twice",
            ),
            (
                format!("{office} default\nlab ipps://10.231.0.21/ipp/print {KEY} default"),
                2,
                "a second default",
            ),
        ] {
            assert_eq!(
                Printers::read(&text),
                Err(Malformed {
                    file: "printers",
                    line,
                    why
                }),
                "{text}"
            );
        }
        let most = (0..=MOST_PRINTERS).fold(String::new(), |mut most, index| {
            let _ = writeln!(most, "p{index} ipps://p{index}.example.lan/ipp/print {KEY}");
            most
        });
        let error = Printers::read(&most).expect_err("refused");
        assert_eq!(error.line, MOST_PRINTERS + 1);
        assert_eq!(error.why, "more printers than the service serves");
        let within = most
            .lines()
            .take(MOST_PRINTERS)
            .fold(String::new(), |mut within, line| {
                let _ = writeln!(within, "{line}");
                within
            });
        assert_eq!(
            Printers::read(&within).expect("read").entries().len(),
            MOST_PRINTERS
        );
    }

    /// Verifies: Q-366 (print rights as runtime data: an account may print
    /// to a printer only where a line says so). Technique: equivalence
    /// partitioning and boundary value analysis. Oracle: the lines.
    #[test]
    fn a_right_is_an_account_s_to_one_printer_and_no_line_is_no_right() {
        let rights =
            Rights::read("office alice\noffice bob\nlab alice\noffice alice\n").expect("read");
        assert!(rights.may_print("alice", "office"));
        assert!(rights.may_print("bob", "office"));
        assert!(rights.may_print("alice", "lab"));
        assert!(!rights.may_print("bob", "lab"));
        assert!(!rights.may_print("carol", "office"));
        assert!(!Rights::read("").expect("read").may_print("alice", "office"));
        for (text, why) in [
            ("office", "not a printer's name and an account's"),
            ("off/ice alice", "no printer's name"),
            ("office Alice", "no account's name"),
            ("office 1alice", "no account's name"),
            ("office alice bob", "no account's name"),
            ("office ", "no account's name"),
        ] {
            assert_eq!(
                Rights::read(text),
                Err(Malformed {
                    file: "print rights",
                    line: 1,
                    why
                }),
                "{text}"
            );
        }
        assert!(Rights::read(&format!("office {}", "a".repeat(32))).is_ok());
        assert!(Rights::read(&format!("office {}", "a".repeat(33))).is_err());
        assert!(Rights::read("office _service-1").is_ok());
        let most = "office alice\n".repeat(MOST_RIGHTS + 1);
        assert_eq!(
            Rights::read(&most).map_err(|error| error.why),
            Err("more rights than the service reads")
        );
        assert!(Rights::read(&"office alice\n".repeat(MOST_RIGHTS)).is_ok());
        assert_eq!(
            Malformed {
                file: "printers",
                line: 3,
                why: "no printer's name"
            }
            .to_string(),
            "line 3 of the printers: no printer's name"
        );
    }

    /// Verifies: decision 0249 (IPPS alone: a printer named by an `ipp`
    /// URI is refused, saying why, and so is every address the IPP client
    /// refuses), and the coordinator's condition of 2026-12-24 (the reason
    /// said). Technique: equivalence partitioning, one refused form each.
    /// Oracle: the reasons, and RFC 7472's `ipps` URI.
    #[test]
    fn a_printer_named_without_tls_or_by_no_ipps_uri_is_refused_saying_why() {
        let unencrypted = Printers::read(&format!("office ipp://10.231.0.20/ipp/print {KEY}"))
            .expect_err("refused");
        assert_eq!(unencrypted.line, 1);
        assert!(
            unencrypted.why.starts_with("an ipp URI") && unencrypted.why.contains("IPPS alone"),
            "{}",
            unencrypted.why
        );
        for uri in [
            "https://10.231.0.20/ipp/print",
            "ipps://10.231.0.20/ipp/print?x",
            "ipps://10.231.0.20/ipp/print#x",
            "ipps://user@10.231.0.20/ipp/print",
            "ipps://10.231.0.20:/ipp/print",
            "ipps://10.231.0.20:0/ipp/print",
            "ipps://fd00::20/ipp/print",
            "ipps:///ipp/print",
        ] {
            let refused = Printers::read(&format!("office {uri} {KEY}")).expect_err(uri);
            assert!(
                refused.why.starts_with("no ipps URI of a printer"),
                "{uri}: {}",
                refused.why
            );
        }
        for uri in [
            "ipps://[fd00::20]:8631/ipp/print",
            "ipps://printer.example.lan",
            "ipps://localhost:631/ipp/print",
        ] {
            assert!(
                Printers::read(&format!("office {uri} {KEY}")).is_ok(),
                "{uri}"
            );
        }
    }

    /// Verifies: the names a URI's path holds unescaped, CUPS's queue
    /// names. Technique: boundary value analysis. Oracle: the rule.
    #[test]
    fn a_printer_s_name_is_held_to_its_form() {
        assert!(is_name("a"));
        assert!(is_name(&"a".repeat(LONGEST_NAME)));
        assert!(!is_name(&"a".repeat(LONGEST_NAME + 1)));
        assert!(!is_name(""));
        assert!(!is_name("a b"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: §7 (the directory's readers never panic on any
        /// input, and what reads is held to its forms). Technique:
        /// property, any text. Oracle: every entry read is a name by the
        /// rule and an ipps URI the client reads again.
        #[test]
        fn any_text_is_read_or_refused_and_what_reads_holds_to_its_forms(text in "\\PC{0,200}") {
            if let Ok(printers) = Printers::read(&text) {
                for entry in printers.entries() {
                    prop_assert!(is_name(&entry.name));
                    let Transport::Ipps(uri) = &entry.transport;
                    prop_assert!(super::Uri::read(uri.as_str()).is_ok());
                }
            }
            if let Ok(rights) = Rights::read(&text) {
                prop_assert!(!rights.may_print("", ""));
            }
        }
    }
}

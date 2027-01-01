// SPDX-License-Identifier: Apache-2.0

//! The devices the service serves and who may print to each: two files
//! the service reads and never writes, in a directory of root's own
//! ([`DIRECTORY`]) that the service's unit reads and cannot change --
//! never its own state directory, where a service that owns the directory
//! could put a link in the place of an absent file for root to write
//! through.
//!
//! - **The devices** ([`PRINTERS`]) are the configuration's own
//!   (`hardcopy_devices`; the owner, D-20261224-1340-2: "The configuration
//!   says where each is"), rendered by the build into this file and by
//!   nothing else (`atomos_config::printing::written` writes it,
//!   [`Printers::read`] reads it):
//!   one line a device, its name -- the queue a caller names --, how it is
//!   reached ([`Transport`]) -- its `ipps` URI, IPP Everywhere's place on
//!   its host, `ipps://<host>/ipp/print` (PWG 5100.14), its host an IPv4
//!   address or a name its network's zone answers -- and the fingerprint
//!   of the key confirmed for it, which TLS takes it by and by nothing
//!   else (decision 0249), where a person has confirmed one. Devices are
//!   not searched for: the configuration names each, its address names it
//!   and its key proves it. An `ipp` URI is refused, saying why: printing
//!   is over IPPS alone. The default is no word of the file: it is the
//!   first device that prints, in the file's order.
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

/// Where the printers are handed to the machine: the file the build
/// renders of the configuration's devices.
pub const PRINTERS: &str = "/etc/atomos-printd/printers";

/// Where the print rights are handed to the machine.
pub const RIGHTS: &str = "/etc/atomos-printd/rights";

/// The most printers the service serves: as many as one print service's
/// configuration names at most.
pub const MOST_PRINTERS: usize = 256;

/// The most rights the service reads.
pub const MOST_RIGHTS: usize = 16_384;

/// The longest printer's name, as CUPS bounds a queue's (127 bytes).
pub const LONGEST_NAME: usize = 127;

/// Where a device's IPP is, on its host: IPP Everywhere's place (PWG
/// 5100.14 section 4.2.1), at IPP's port, 631, which an `ipps` URI that
/// names no port means (RFC 7472).
pub const PATH: &str = "/ipp/print";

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

/// A device of the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its name on this machine: the queue a caller names.
    pub name: String,
    /// How it is reached.
    pub transport: Transport,
    /// The key confirmed for it; none where no person has confirmed one
    /// yet, and nothing is sent to it.
    pub key: Option<Fingerprint>,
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

/// The directory's devices, in the order the file names them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Printers(Vec<Entry>);

impl Printers {
    /// The devices `input` names: one line each, its name, its `ipps`
    /// URI and the fingerprint of its key where one is confirmed
    /// (`SHA256:` and the digest in unpadded base64), as the build's
    /// `atomos_config::printing::written` writes them: `office ipps://10.231.0.20/ipp/print SHA256:...`,
    /// `lab ipps://lab.printers.example.org/ipp/print`.
    ///
    /// # Errors
    ///
    /// [`Malformed`] at the first line that is not so -- an `ipp` URI among
    /// them, or one the IPP client refuses ([`Uri::read`]) -- a name or an
    /// address named twice, or a device past [`MOST_PRINTERS`].
    pub fn read(input: &str) -> Result<Self, Malformed> {
        let mut entries: Vec<Entry> = Vec::new();
        for (index, line) in input.lines().enumerate() {
            let refused = |why| Malformed {
                file: "printers",
                line: index + 1,
                why,
            };
            let words: Vec<&str> = line.split(' ').collect();
            let (name, uri, key) = match words.as_slice() {
                [name, uri] => (*name, *uri, None),
                [name, uri, key] => (*name, *uri, Some(*key)),
                _ => {
                    return Err(refused(
                        "not a name, an ipps URI and the fingerprint of a key at most",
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
            let key = key
                .map(Fingerprint::from_str)
                .transpose()
                .map_err(|_| refused("no key's fingerprint"))?;
            if entries.iter().any(|entry| entry.name == name) {
                return Err(refused("a printer's name named twice"));
            }
            let transport = Transport::Ipps(uri);
            if entries.iter().any(|entry| entry.reaches_as(&transport)) {
                return Err(refused("a printer's address named twice"));
            }
            if entries.len() == MOST_PRINTERS {
                return Err(refused("more printers than the service serves"));
            }
            entries.push(Entry {
                name: name.to_owned(),
                transport,
                key,
            });
        }
        Ok(Self(entries))
    }

    /// Every device, in the file's order.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.0
    }

    /// The device of `name`.
    #[must_use]
    pub fn named(&self, name: &str) -> Option<&Entry> {
        self.0.iter().find(|entry| entry.name == name)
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
            // An account by Debian's rule of a system account's name, the
            // rule the machine's accounts are read by (`atomos_peer::accounts`).
            if !atomos_accounts::name::Rule::System.admits(account) {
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

    // The build's one writer of the devices' file, which the service's
    // one reader is held to (a dev-dependency alone: decision 0249).
    use atomos_config::printing::written;
    use proptest::prelude::*;

    use super::{
        DIRECTORY, LONGEST_NAME, MOST_PRINTERS, MOST_RIGHTS, Malformed, PRINTERS, Printers, RIGHTS,
        Rights, Transport, is_name,
    };

    /// Verifies: decision 0249 (the program takes nothing of the
    /// configuration's crate but in its tests; its places and bounds are
    /// its own, held to the build's). Technique: specification -- each of
    /// the program's constants beside the build's it answers. Oracle: the
    /// configuration's `printing` and `schema::hardcopy::MOST`.
    #[test]
    fn the_program_s_places_and_bounds_are_the_build_s() {
        assert_eq!(DIRECTORY, atomos_config::printing::PRINTD_DIRECTORY);
        assert_eq!(PRINTERS, atomos_config::printing::PRINTERS);
        assert_eq!(super::PATH, atomos_config::printing::IPP_PATH);
        assert_eq!(MOST_PRINTERS, atomos_config::schema::hardcopy::MOST);
    }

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
    const URI: &str = "ipps://10.231.0.20/ipp/print";

    /// Verifies: D-20261224-1340-2 and -1400 (the configuration's devices,
    /// each by its name, where it is and its key where one is confirmed,
    /// in the order written, reached at IPP Everywhere's place; no default
    /// word). Technique: equivalence partitioning -- an address and a key,
    /// a name without a key. Oracle: the entries the lines name, and PWG
    /// 5100.14's `ipps://<host>:631/ipp/print`.
    #[test]
    fn the_rendered_devices_are_read_in_order_each_at_ipp_everywhere_s_place() {
        let text = written([
            ("office", "10.231.0.20", Some(KEY)),
            ("lab-2", "lab-2.printers.example.org", None),
        ]);
        assert_eq!(
            text,
            format!(
                "office ipps://10.231.0.20/ipp/print {KEY}\n\
                 lab-2 ipps://lab-2.printers.example.org/ipp/print\n"
            )
        );
        let read = Printers::read(&text).expect("read");
        let names: Vec<&str> = read
            .entries()
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(names, ["office", "lab-2"]);
        assert_eq!(
            read.named("office")
                .map(|entry| entry.transport.to_string()),
            Some("ipps://10.231.0.20/ipp/print".to_owned())
        );
        let Some(Transport::Ipps(lab)) = read.named("lab-2").map(|entry| &entry.transport) else {
            panic!("lab-2 is reached over IPPS");
        };
        assert_eq!(
            lab.https(),
            "https://lab-2.printers.example.org:631/ipp/print"
        );
        assert_eq!(
            read.named("office")
                .and_then(|entry| entry.key)
                .map(|key| key.to_string()),
            Some(KEY.to_owned())
        );
        assert_eq!(read.named("lab-2").map(|entry| entry.key), Some(None));
        assert_eq!(read.named("nowhere"), None);
        assert_eq!(Printers::read("").expect("read").entries(), []);
        assert_eq!(written([]), "");
    }

    /// Verifies: decision 0249 (a printer the service cannot be sure of is
    /// none: the file refused whole at its first wrong line). Technique:
    /// error guessing, one wrong line each. Oracle: the line and the
    /// reason.
    #[test]
    fn a_line_of_the_devices_that_does_not_read_refuses_the_file() {
        let office = format!("office {URI} {KEY}");
        let shape = "not a name, an ipps URI and the fingerprint of a key at most";
        for (text, line, why) in [
            (format!("{office} extra"), 1, shape),
            ("office".to_owned(), 1, shape),
            // The former default's word is no key.
            (format!("{office} default"), 1, shape),
            (format!("off/ice {URI} {KEY}"), 1, "no printer's name"),
            (
                format!("office {URI} SHA256:short"),
                1,
                "no key's fingerprint",
            ),
            (format!("office {URI} default"), 1, "no key's fingerprint"),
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
                "office ipps://printer.example/ipp/print\nlab ipps://Printer.EXAMPLE/ipp/print"
                    .to_owned(),
                2,
                "a printer's address named twice",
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
            let _ = writeln!(most, "p{index} ipps://p{index}.example.lan/ipp/print");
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

    /// Verifies: decision 0249 (IPPS alone: a printer named by an `ipp`
    /// URI is refused, saying why, and so is every address the IPP client
    /// refuses), and the coordinator's condition of 2026-12-24 (the reason
    /// said). Technique: equivalence partitioning, one refused form each.
    /// Oracle: the reasons, and RFC 7472's `ipps` URI.
    #[test]
    fn a_printer_named_without_tls_or_by_no_ipps_uri_is_refused_saying_why() {
        let unencrypted =
            Printers::read("office ipp://10.231.0.20/ipp/print").expect_err("refused");
        assert_eq!(unencrypted.line, 1);
        assert!(
            unencrypted.why.starts_with("an ipp URI") && unencrypted.why.contains("IPPS alone"),
            "{}",
            unencrypted.why
        );
        for uri in [
            "https://10.231.0.20/ipp/print",
            "ipps://10.231.0.20/ipp/print?x",
            "ipps://user@10.231.0.20/ipp/print",
            "ipps:///ipp/print",
            "ipps://10.231.0.20/ipp/print#x",
            "ipps://10.231.0.20:0/ipp/print",
            "ipps://fd00::20/ipp/print",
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
            // An empty port is none, IPPS's own (RFC 3986 section 3.2.3),
            // as the one reader of a web address reads it.
            "ipps://10.231.0.20:/ipp/print",
        ] {
            assert!(
                Printers::read(&format!("office {uri} {KEY}")).is_ok(),
                "{uri}"
            );
        }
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
        assert!(Rights::read("office _apt\noffice nobody").is_ok());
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
        /// rule and an ipps URI the client reads again, at IPP
        /// Everywhere's place.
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

        /// Verifies: D-20261224-1340-2 (the build's rendering and the
        /// service's reading are one format). Technique: property, round
        /// trip of any names, addresses and keys present or absent.
        /// Oracle: what was written.
        #[test]
        fn what_is_written_is_read_back_as_it_was(
            devices in proptest::collection::vec(
                ("[a-z][a-z0-9-]{0,20}", any::<[u8; 3]>(), any::<Option<Vec<u8>>>()),
                0..8,
            )
        ) {
            // Each its own name and address: the index in both.
            let devices: Vec<(String, String, Option<String>)> = devices
                .into_iter()
                .enumerate()
                .map(|(index, (name, [a, b, c], key))| {
                    let index = u8::try_from(index).unwrap_or(u8::MAX);
                    (
                        format!("{name}-{index}"),
                        std::net::Ipv4Addr::new(a, b, c, index).to_string(),
                        key.map(|spki| super::Fingerprint::of(&spki).to_string()),
                    )
                })
                .collect();
            let text = written(
                devices
                    .iter()
                    .map(|(name, host, key)| (name.as_str(), host.as_str(), key.as_deref())),
            );
            let read = Printers::read(&text).expect("what is written reads");
            prop_assert_eq!(read.entries().len(), devices.len());
            for ((name, host, key), entry) in devices.iter().zip(read.entries()) {
                prop_assert_eq!(&entry.name, name);
                prop_assert_eq!(entry.transport.to_string(), format!("ipps://{host}{}", super::PATH));
                prop_assert_eq!(entry.key.map(|key| key.to_string()), key.clone());
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The printers the service serves and who may print to each: runtime data
//! (Q-366, Q-487), handed to the machine as two files the service reads and
//! never writes.
//!
//! - **The printers** ([`PRINTERS`]) are the device directory's (Q-487):
//!   one line a printer, its name on this machine -- the queue a caller
//!   names --, its UUID, which it advertises under DNS-SD and is found by
//!   wherever it moved, and the key confirmed for it, which TLS takes it by
//!   and by nothing else (decision 0249); one of them may be marked the
//!   default. A printer that names no UUID cannot be told from another
//!   device advertising its name, and is none the directory can hold.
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

/// Where the device directory's printers are handed to the machine.
pub const PRINTERS: &str = "/var/lib/atomos-printd/printers";

/// Where the print rights are handed to the machine.
pub const RIGHTS: &str = "/var/lib/atomos-printd/rights";

/// The most printers the service serves.
pub const MOST_PRINTERS: usize = 256;

/// The most rights the service reads.
pub const MOST_RIGHTS: usize = 16_384;

/// The longest printer's name, as CUPS bounds a queue's (127 bytes).
pub const LONGEST_NAME: usize = 127;

/// The word that marks the default printer.
const DEFAULT: &str = "default";

/// A printer of the device directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its name on this machine: the queue a caller names.
    pub name: String,
    /// Its UUID, in lower case, as it advertises it.
    pub uuid: String,
    /// The key confirmed for it.
    pub key: Fingerprint,
    /// Whether it is the machine's default printer.
    pub default: bool,
}

/// The device directory's printers, in the order the file names them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Printers(Vec<Entry>);

impl Printers {
    /// The printers `input` names: one line each, its name, its UUID and its
    /// key (`SHA256:` and the digest in unpadded base64), and `default` after
    /// them on one line at most.
    ///
    /// # Errors
    ///
    /// [`Malformed`] at the first line that is not so, a name or a UUID named
    /// twice, a second default, or a printer past [`MOST_PRINTERS`].
    pub fn read(input: &str) -> Result<Self, Malformed> {
        let mut entries: Vec<Entry> = Vec::new();
        for (index, line) in input.lines().enumerate() {
            let refused = |why| Malformed {
                file: "printers",
                line: index + 1,
                why,
            };
            let words: Vec<&str> = line.split(' ').collect();
            let (name, uuid, key, default) = match words.as_slice() {
                [name, uuid, key] => (*name, *uuid, *key, false),
                [name, uuid, key, DEFAULT] => (*name, *uuid, *key, true),
                _ => {
                    return Err(refused(
                        "not a name, a UUID and a key, and `default` at most",
                    ));
                }
            };
            if !is_name(name) {
                return Err(refused("no printer's name"));
            }
            if !is_uuid(uuid) {
                return Err(refused("no UUID in lower case"));
            }
            let key = Fingerprint::from_str(key).map_err(|_| refused("no key's fingerprint"))?;
            if entries.iter().any(|entry| entry.name == name) {
                return Err(refused("a printer's name named twice"));
            }
            if entries.iter().any(|entry| entry.uuid == uuid) {
                return Err(refused("a printer's UUID named twice"));
            }
            if default && entries.iter().any(|entry| entry.default) {
                return Err(refused("a second default"));
            }
            if entries.len() == MOST_PRINTERS {
                return Err(refused("more printers than the service serves"));
            }
            entries.push(Entry {
                name: name.to_owned(),
                uuid: uuid.to_owned(),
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

atomos_error::error! {
    /// A file of the directory that does not read: which, the line counted
    /// from one, and what is wrong with it.
    #[error("line {line} of the {file}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Malformed {
        /// Which file: `printers` or `print rights`.
        pub file: &'static str,
        /// The line.
        pub line: usize,
        /// What is wrong with it.
        pub why: &'static str,
    }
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

/// Whether `uuid` is a UUID in lower case: 32 hexadecimal digits in groups
/// of 8, 4, 4, 4 and 12, joined by hyphens.
#[must_use]
pub fn is_uuid(uuid: &str) -> bool {
    let groups: Vec<&str> = uuid.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, length)| {
            group.len() == length
                && group
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{
        LONGEST_NAME, MOST_PRINTERS, MOST_RIGHTS, Malformed, Printers, Rights, is_name, is_uuid,
    };

    /// A key's fingerprint as the directory writes one.
    const KEY: &str = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";

    /// The UUID of a printer.
    const UUID: &str = "4d2a6c4e-1f0b-4c7d-9a51-0e2f3b6d7c81";

    /// Verifies: Q-487 (the device directory's printers, each by its name,
    /// its UUID and its key, one the default). Technique: equivalence
    /// partitioning. Oracle: the entries the lines name.
    #[test]
    fn the_directory_s_printers_are_read_in_order_one_the_default() {
        let read = Printers::read(&format!(
            "office {UUID} {KEY}\nlab-2 00000000-0000-1000-8000-000000000002 {KEY} default\n"
        ))
        .expect("read");
        let names: Vec<&str> = read
            .entries()
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(names, ["office", "lab-2"]);
        assert_eq!(
            read.named("office").map(|entry| entry.uuid.as_str()),
            Some(UUID)
        );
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
        let office = format!("office {UUID} {KEY}");
        for (text, line, why) in [
            (
                format!("{office} extra"),
                1,
                "not a name, a UUID and a key, and `default` at most",
            ),
            (
                "office".to_owned(),
                1,
                "not a name, a UUID and a key, and `default` at most",
            ),
            (format!("off/ice {UUID} {KEY}"), 1, "no printer's name"),
            (
                format!("office {} {KEY}", UUID.to_uppercase()),
                1,
                "no UUID in lower case",
            ),
            (
                format!("office {UUID} SHA256:short"),
                1,
                "no key's fingerprint",
            ),
            (
                format!("{office}\n{office}"),
                2,
                "a printer's name named twice",
            ),
            (
                format!("{office}\nlab {UUID} {KEY}"),
                2,
                "a printer's UUID named twice",
            ),
            (
                format!("{office} default\nlab 00000000-0000-1000-8000-000000000002 {KEY} default"),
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
            let _ = writeln!(most, "p{index} 00000000-0000-1000-8000-{index:012x} {KEY}");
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
                why: "no UUID in lower case"
            }
            .to_string(),
            "line 3 of the printers: no UUID in lower case"
        );
    }

    /// Verifies: the names a URI's path holds unescaped, CUPS's queue
    /// names. Technique: boundary value analysis. Oracle: the rule.
    #[test]
    fn a_printer_s_name_and_a_uuid_are_held_to_their_forms() {
        assert!(is_name("a"));
        assert!(is_name(&"a".repeat(LONGEST_NAME)));
        assert!(!is_name(&"a".repeat(LONGEST_NAME + 1)));
        assert!(!is_name(""));
        assert!(!is_name("a b"));
        assert!(is_uuid(UUID));
        assert!(!is_uuid("4d2a6c4e1f0b4c7d9a510e2f3b6d7c81"));
        assert!(!is_uuid("4d2a6c4e-1f0b-4c7d-9a51-0e2f3b6d7c8g"));
        assert!(!is_uuid("4d2a6c4e-1f0b-4c7d-9a51-0e2f3b6d7c8"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: §7 (the directory's readers never panic on any
        /// input, and what reads is held to its forms). Technique:
        /// property, any text. Oracle: every entry read is a name and a
        /// UUID by the rules.
        #[test]
        fn any_text_is_read_or_refused_and_what_reads_holds_to_its_forms(text in "\\PC{0,200}") {
            if let Ok(printers) = Printers::read(&text) {
                for entry in printers.entries() {
                    prop_assert!(is_name(&entry.name));
                    prop_assert!(is_uuid(&entry.uuid));
                }
            }
            if let Ok(rights) = Rights::read(&text) {
                prop_assert!(!rights.may_print("", ""));
            }
        }
    }
}

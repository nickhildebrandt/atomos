// SPDX-License-Identifier: Apache-2.0

//! The build's declaration as a file: JSON at [`PLACE`], written by one
//! function ([`Written::json`]) and read by one ([`read`]), which the
//! program reads at its start and holds the kernel's table to.
//!
//! The file names each set's writers by their accounts, never by their
//! numbers: an image's numbers are given as its accounts are made, so the
//! build cannot know them. The program resolves them against `/etc/passwd`
//! at its start ([`Written::declaration`]): an account the image does not
//! have grants nothing, and is said; root's account is refused as a
//! writer by the declaration itself, as root's number is.
//!
//! **Read strictly and bounded** (§7, the fuzz target
//! `read_firewall_declaration`): at most [`LONGEST`] bytes, every field
//! the form's and each once -- a field it does not know, one missing or of
//! another type refuses the file --; a key of one to five of nft's field
//! words, the flags among nft's four words and each once, a timeout of
//! whole seconds, at most [`MOST_SETS`] sets and [`MOST_WRITERS`] writers
//! a set, each an account's name as passwd(5) holds one.
//!
//! ```
//! use atomos_firewall::file::{self, Written};
//!
//! let text = br#"{
//!   "table": {"family": "inet", "name": "atomos"},
//!   "sets": [{"name": "steer", "key": ["ipv4_addr"], "flags": [],
//!             "timeout": null, "size": 64, "writers": ["atomos-link-agent"]}]
//! }"#;
//! let written: Written = file::read(text)?;
//! let passwd = "atomos-link-agent:x:990:990::/:/usr/sbin/nologin\n";
//! let (declaration, absent) = written.declaration(passwd)?;
//! assert!(absent.is_empty());
//! assert!(declaration.set("steer").is_some_and(|set| set.writers.contains(&990)));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::collections::BTreeSet;
use std::time::Duration;

use atomos_netlink::nftables::sets::{Field, Flags, Key, Set};
use atomos_netlink::nftables::{TableFamily, TableName};
use atomos_terminal_text::Foreign;
use serde::{Deserialize, Serialize};

use crate::declaration::{self, Declaration, Declared};

/// The program's configuration directory (`ConfigurationDirectory=` of
/// its unit, systemd.exec(5)), under `/etc`, which systemd names to the
/// program as `CONFIGURATION_DIRECTORY`.
pub const DIRECTORY: &str = "atomos-firewall";

/// The declaration's file in [`DIRECTORY`].
pub const NAME: &str = "declaration.json";

/// Where an image holds the build's declaration: written by the build,
/// read by the program at its start -- one path for both.
pub const PLACE: &str = "/etc/atomos-firewall/declaration.json";

/// The longest file read: a MiB.
pub const LONGEST: usize = 1 << 20;

/// The most sets a declaration holds.
pub const MOST_SETS: usize = 1024;

/// The most writers one set names.
pub const MOST_WRITERS: usize = 16;

/// The longest account's name, as useradd(8) takes one.
const LONGEST_ACCOUNT: usize = 32;

/// The table, as the file names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrittenTable {
    /// Its family, in nft's word: `inet`, `ip`, `ip6`, `arp`, `bridge`,
    /// `netdev`.
    pub family: String,
    /// Its name.
    pub name: String,
}

/// A set, as the file declares it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrittenSet {
    /// Its name.
    pub name: String,
    /// Its key's fields, in nft's words: `ipv4_addr`, `ipv6_addr`,
    /// `ether_addr`, `inet_service`.
    pub key: Vec<String>,
    /// Its flags, in nft's words: `constant`, `interval`, `timeout`,
    /// `dynamic`.
    pub flags: Vec<String>,
    /// How many seconds an element added with no timeout of its own stays;
    /// none for for ever.
    pub timeout: Option<u32>,
    /// The most elements it holds; none for the kernel's choice.
    pub size: Option<u32>,
    /// The accounts whose programs may ask for its elements.
    pub writers: Vec<String>,
}

/// The declaration, as the file holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Written {
    /// The table.
    pub table: WrittenTable,
    /// Its sets.
    pub sets: Vec<WrittenSet>,
}

atomos_error::error! {
    /// Why a file is no declaration.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Longer than [`LONGEST`].
        #[error("the declaration is longer than {LONGEST} bytes")]
        Long,
        /// No JSON of the form: what the JSON reader said, a control or an
        /// escape of the file's that it quotes escaped.
        #[error("the declaration is not of its form: {0}")]
        Malformed(String),
        /// A family nft has no word for.
        #[error("the table's family {} is none of nft's", quoted(.0))]
        Family(String),
        /// More than [`MOST_SETS`] sets.
        #[error("the declaration declares more than {MOST_SETS} sets")]
        Sets,
        /// A key's field nft has no word for, or a key of no field or of more
        /// than five.
        #[error("set {} has a key nft does not write", quoted(.0))]
        Key(String),
        /// A flag that is none of the four, or one written twice.
        #[error("set {} has a flag nft does not write, or one twice", quoted(.0))]
        Flag(String),
        /// More than [`MOST_WRITERS`] writers, an account named twice, or a
        /// name no account has.
        #[error(
            "set {} names its writers otherwise than by up to {MOST_WRITERS} accounts, each once", quoted(.0)
        )]
        Writers(String),
        /// What the declaration itself refuses.
        #[error(transparent)]
        Refused(#[from] declaration::Refusal),
    }
}

/// A name of the file, quoted.
fn quoted(name: &str) -> String {
    Foreign::new(name.as_bytes()).quoted()
}

/// The declaration a file's `input` holds.
///
/// # Errors
///
/// [`Error`], naming the first part that is not as the form holds it.
pub fn read(input: &[u8]) -> Result<Written, Error> {
    if input.len() > LONGEST {
        return Err(Error::Long);
    }
    let written: Written = atomos_json::from_slice(input)
        .map_err(|error| Error::Malformed(Foreign::new(error.to_string().as_bytes()).escaped()))?;
    written.checked()?;
    Ok(written)
}

/// An account's name as passwd(5) holds one and useradd(8) makes one: a
/// lower-case letter or `_` first, then lower-case letters, digits, `_`
/// and `-`, at most 32 bytes.
fn is_account(name: &str) -> bool {
    let mut bytes = name.bytes();
    (1..=LONGEST_ACCOUNT).contains(&name.len())
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first == b'_')
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

impl Written {
    /// The declaration as its file holds it: JSON, indented, ended by a
    /// line feed.
    #[must_use]
    pub fn json(&self) -> String {
        // Strings, numbers and lists alone: JSON takes each, and there is
        // no failure to say.
        let mut text = atomos_json::to_string_pretty(self).unwrap_or_default();
        text.push('\n');
        text
    }

    /// Every part the form bounds, checked; the declaration's own
    /// refusals are checked where it is made.
    fn checked(&self) -> Result<(), Error> {
        family(&self.table.family)?;
        if self.sets.len() > MOST_SETS {
            return Err(Error::Sets);
        }
        for set in &self.sets {
            key(set)?;
            flags(set)?;
            let accounts = set.writers.iter().collect::<BTreeSet<_>>();
            if set.writers.len() > MOST_WRITERS
                || accounts.len() != set.writers.len()
                || !set.writers.iter().all(|writer| is_account(writer))
            {
                return Err(Error::Writers(set.name.clone()));
            }
        }
        Ok(())
    }

    /// The declaration, each set's writers the numbers `passwd` -- the
    /// text of `/etc/passwd` -- gives their accounts, and the accounts it
    /// does not have, each with its set: they grant nothing.
    ///
    /// # Errors
    ///
    /// [`Error`] where the file is not of its form, and what
    /// [`Declaration::new`] refuses -- root among a set's writers among
    /// it.
    pub fn declaration(&self, passwd: &str) -> Result<(Declaration, Vec<Absent>), Error> {
        self.checked()?;
        let mut absent = Vec::new();
        let sets = self
            .sets
            .iter()
            .map(|set| {
                let writers = set
                    .writers
                    .iter()
                    .filter_map(|account| {
                        let uid = uid_of(passwd, account);
                        if uid.is_none() {
                            absent.push(Absent {
                                set: set.name.clone(),
                                account: account.clone(),
                            });
                        }
                        uid
                    })
                    .collect::<BTreeSet<_>>();
                Ok(Declared {
                    set: Set {
                        name: set.name.clone(),
                        key: key(set)?,
                        flags: flags(set)?,
                        timeout: set
                            .timeout
                            .map(|seconds| Duration::from_secs(u64::from(seconds))),
                        size: set.size,
                    },
                    writers,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let table = TableName {
            family: family(&self.table.family)?,
            name: self.table.name.clone(),
        };
        Ok((Declaration::new(table, sets)?, absent))
    }
}

/// A writer the file names whose account the image does not have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Absent {
    /// The set it would write.
    pub set: String,
    /// The account.
    pub account: String,
}

impl std::fmt::Display for Absent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the image has no account {}, which the build names a writer of set {}: it writes \
             nothing",
            quoted(&self.account),
            quoted(&self.set)
        )
    }
}

/// The uid of `account` in `passwd`: that of the first entry of passwd(5)
/// whose name is the account's.
fn uid_of(passwd: &str, account: &str) -> Option<u32> {
    atomos_accounts::passwd::entries(passwd)
        .find(|entry| entry.name == account)
        .map(|entry| entry.uid)
}

/// The family of nft's `word`.
fn family(word: &str) -> Result<TableFamily, Error> {
    [
        TableFamily::Inet,
        TableFamily::Ipv4,
        TableFamily::Ipv6,
        TableFamily::Arp,
        TableFamily::Bridge,
        TableFamily::Netdev,
    ]
    .into_iter()
    .find(|family| family.word() == word)
    .ok_or_else(|| Error::Family(word.to_owned()))
}

/// The key `set` declares.
fn key(set: &WrittenSet) -> Result<Key, Error> {
    let refused = || Error::Key(set.name.clone());
    let fields = set
        .key
        .iter()
        .map(|word| {
            [Field::Ipv4, Field::Ipv6, Field::Ether, Field::Port]
                .into_iter()
                .find(|field| field.word() == word)
                .ok_or_else(refused)
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Key::new(fields).map_err(|_| refused())
}

/// The flags `set` declares, each once.
fn flags(set: &WrittenSet) -> Result<Flags, Error> {
    let mut flags = Flags::default();
    for word in &set.flags {
        let flag = match word.as_str() {
            "constant" => &mut flags.constant,
            "interval" => &mut flags.interval,
            "timeout" => &mut flags.timeout,
            "dynamic" => &mut flags.dynamic,
            _ => return Err(Error::Flag(set.name.clone())),
        };
        if *flag {
            return Err(Error::Flag(set.name.clone()));
        }
        *flag = true;
    }
    Ok(flags)
}

#[cfg(test)]
mod tests {
    use atomos_netlink::nftables::TableFamily;
    use atomos_netlink::nftables::sets::Field;
    use proptest::prelude::{any, proptest};

    use super::{Absent, Error, LONGEST, MOST_SETS, Written, WrittenSet, WrittenTable, read};
    use crate::declaration::Refusal;

    const PASSWD: &str = "root:x:0:0::/root:/bin/sh\n\
                          atomos-link-agent:x:990:990::/:/usr/sbin/nologin\n\
                          atomos-node:x:991:991::/:/usr/sbin/nologin\n";

    fn set(name: &str, writers: &[&str]) -> WrittenSet {
        WrittenSet {
            name: name.to_owned(),
            key: vec!["ipv4_addr".to_owned(), "inet_service".to_owned()],
            flags: vec!["timeout".to_owned()],
            timeout: Some(600),
            size: Some(64),
            writers: writers.iter().map(|&writer| writer.to_owned()).collect(),
        }
    }

    fn written(sets: Vec<WrittenSet>) -> Written {
        Written {
            table: WrittenTable {
                family: "inet".to_owned(),
                name: "atomos".to_owned(),
            },
            sets,
        }
    }

    /// Verifies: REQ-FIREWALL-229. Technique: partition, a writer the
    /// image has and one it lacks, the declaration written and read back.
    /// Oracle: specification, the file's form.
    /// A declaration written reads back as itself and resolves its
    /// writers by their accounts: an account the image has its number, one
    /// it lacks nothing, said with its set.
    #[test]
    fn a_declaration_written_reads_back_and_resolves_its_writers_by_account() {
        let written = written(vec![
            set("attested", &["atomos-link-agent", "atomos-scanner"]),
            set("pods_own", &["atomos-node"]),
            WrittenSet {
                writers: Vec::new(),
                flags: vec!["interval".to_owned()],
                key: vec!["ipv4_addr".to_owned()],
                timeout: None,
                size: None,
                ..set("blocked", &[])
            },
        ]);
        let read = read(written.json().as_bytes()).expect("read");
        assert_eq!(read, written);
        assert!(written.json().ends_with("}\n"));
        let (declaration, absent) = read.declaration(PASSWD).expect("declared");
        assert_eq!(declaration.table().family, TableFamily::Inet);
        assert_eq!(declaration.table().name, "atomos");
        let attested = declaration.set("attested").expect("declared");
        assert_eq!(attested.writers.iter().copied().collect::<Vec<_>>(), [990]);
        assert_eq!(attested.set.key.fields(), [Field::Ipv4, Field::Port]);
        assert!(attested.set.flags.timeout && !attested.set.flags.interval);
        assert_eq!(
            attested.set.timeout.map(|timeout| timeout.as_secs()),
            Some(600)
        );
        assert_eq!(attested.set.size, Some(64));
        assert_eq!(
            declaration
                .set("pods_own")
                .map(|set| set.writers.iter().copied().collect::<Vec<_>>()),
            Some(vec![991])
        );
        assert!(
            declaration
                .set("blocked")
                .is_some_and(|set| set.set.flags.interval)
        );
        assert_eq!(
            absent,
            [Absent {
                set: "attested".to_owned(),
                account: "atomos-scanner".to_owned()
            }]
        );
        assert_eq!(
            absent[0].to_string(),
            "the image has no account \"atomos-scanner\", which the build names a writer of set \
             \"attested\": it writes nothing"
        );
    }

    /// Verifies: REQ-FIREWALL-229. Technique: partition, each part the
    /// form bounds; boundary, the longest file and the most sets. Oracle:
    /// specification, the file's form.
    /// A file longer than its bound, no JSON of the form -- a field it
    /// does not know, one missing --, a family, a key's field or a flag nft
    /// has no word for, a flag twice, a key of no field or of six, more
    /// sets than the bound, a writer twice, more writers than the bound, a
    /// name no account has, and root as a writer are each refused, said.
    #[test]
    fn each_part_out_of_the_form_is_refused_said() {
        let refused = |written: Written| read(written.json().as_bytes());
        assert_eq!(read(&vec![b' '; LONGEST + 1]), Err(Error::Long));
        let mut text = written(vec![set("steer", &[])]).json();
        text = text.replace("\"size\"", "\"bound\"");
        assert!(matches!(read(text.as_bytes()), Err(Error::Malformed(_))));
        assert!(matches!(
            read(b"{\"table\":{\"family\":\"inet\",\"name\":\"a\"}}"),
            Err(Error::Malformed(_))
        ));
        // A field's name the file holds is said with its controls escaped.
        let malformed = read(b"{\"ta\\u0007ble\":1}");
        assert!(
            matches!(&malformed, Err(Error::Malformed(said))
                if said.contains("unknown field") && !said.contains('\u{7}')),
            "{malformed:?}"
        );
        let mut family = written(Vec::new());
        family.table.family = "ipv5".to_owned();
        assert_eq!(
            refused(family.clone()),
            Err(Error::Family("ipv5".to_owned()))
        );
        assert_eq!(
            Error::Family("ipv5".to_owned()).to_string(),
            "the table's family \"ipv5\" is none of nft's"
        );
        for key in [vec![], vec!["ipv4_address"], vec!["ipv4_addr"; 6]] {
            let mut bad = set("steer", &[]);
            bad.key = key.iter().map(|&word| word.to_owned()).collect();
            assert_eq!(
                refused(written(vec![bad])),
                Err(Error::Key("steer".to_owned()))
            );
        }
        for flags in [vec!["counter"], vec!["timeout", "timeout"]] {
            let mut bad = set("steer", &[]);
            bad.flags = flags.iter().map(|&word| word.to_owned()).collect();
            assert_eq!(
                refused(written(vec![bad])),
                Err(Error::Flag("steer".to_owned()))
            );
        }
        let many = (0..=MOST_SETS)
            .map(|place| set(&format!("s{place}"), &[]))
            .collect::<Vec<_>>();
        assert_eq!(refused(written(many.clone())), Err(Error::Sets));
        assert!(refused(written(many[..MOST_SETS].to_vec())).is_ok());
        let accounts = (0..=super::MOST_WRITERS)
            .map(|place| format!("a{place}"))
            .collect::<Vec<_>>();
        let names = accounts.iter().map(String::as_str).collect::<Vec<_>>();
        for writers in [
            &["atomos-node", "atomos-node"][..],
            &names[..],
            &["Atomos"],
            &["9node"],
            &[""],
            &["a b"],
        ] {
            assert_eq!(
                refused(written(vec![set("steer", writers)])),
                Err(Error::Writers("steer".to_owned())),
                "{writers:?}"
            );
        }
        assert!(refused(written(vec![set("steer", &names[..super::MOST_WRITERS])])).is_ok());
        assert!(
            refused(written(vec![set(
                "steer",
                &["_a-1", "b0123456789012345678901234567890"]
            )]))
            .is_ok()
        );
        assert_eq!(
            refused(written(vec![set(
                "steer",
                &["b01234567890123456789012345678901"]
            )])),
            Err(Error::Writers("steer".to_owned()))
        );
        let root = written(vec![set("steer", &["root"])]);
        assert_eq!(
            root.declaration(PASSWD),
            Err(Error::Refused(Refusal::Root("steer".to_owned())))
        );
        let mut otherwise = written(vec![set("steer", &[])]);
        otherwise.sets[0].key = vec!["ipv6_addr".to_owned()];
        otherwise.sets[0].flags = vec!["timeout".to_owned(), "x".to_owned()];
        assert_eq!(
            otherwise.declaration(PASSWD),
            Err(Error::Flag("steer".to_owned()))
        );
    }

    /// The seed `name` of the fuzz target `read_firewall_declaration`.
    fn seed(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/../../fuzz/corpus/read_firewall_declaration/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("a seed")
    }

    /// Verifies: REQ-FIREWALL-229. Technique: partition, each seed of the
    /// fuzz target. Oracle: specification, the file's form and the
    /// declaration's refusals.
    /// A gateway's declaration reads and declares its writers; one that
    /// names writers of a dynamic set reads and is refused as declared;
    /// the file's place is the configuration directory's.
    #[test]
    fn each_seed_reads_as_what_it_stands_for() {
        let (declaration, absent) = read(&seed("gateway.json"))
            .expect("read")
            .declaration(PASSWD)
            .expect("declared");
        assert_eq!(absent, []);
        assert_eq!(declaration.sets().count(), 3);
        assert_eq!(
            read(&seed("refused.json"))
                .expect("read")
                .declaration(PASSWD),
            Err(Error::Refused(Refusal::Unwritable("steer".to_owned())))
        );
        assert_eq!(
            super::PLACE,
            format!("/etc/{}/{}", super::DIRECTORY, super::NAME)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-FIREWALL-229. Technique: property, any bytes.
        /// Oracle: specification, the reader's bounds.
        /// Any bytes are read or refused, never more than the bound taken,
        /// and what is read is written and read back as itself.
        #[test]
        fn any_bytes_are_read_or_refused_and_what_reads_round_trips(
            input in proptest::collection::vec(any::<u8>(), 0..512)
        ) {
            if let Ok(written) = read(&input) {
                assert_eq!(read(written.json().as_bytes()), Ok(written));
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The build's declaration as the owner takes it: the file's form and its
//! one reader are the interface's ([`atomos_firewall_interface::file`]),
//! read at the program's start; this is what the owner
//! makes of it -- the sets of its table as the kernel is to hold them, and
//! each set's writers resolved from their accounts' names to their numbers
//! against `/etc/passwd` ([`declaration()`]).
//!
//! An account the image does not have grants nothing, and is said; root's
//! account is refused as a writer by the declaration itself, as root's
//! number is.
//!
//! ```
//! use atomos_firewall::file;
//! use atomos_firewall_interface::file::{Writers, Written};
//! use atomos_ruleset::rules::{Key, Ruleset, Set, Table};
//!
//! let mut steer = Set::new("steer", Key::Ipv4AndPort);
//! steer.size = Some(64);
//! let table = Table {
//!     name: "atomos".to_owned(),
//!     line: 0,
//!     sets: vec![steer],
//!     limits: Vec::new(),
//!     counters: Vec::new(),
//!     timeouts: Vec::new(),
//!     chains: Vec::new(),
//! };
//! let mut written = Written::of(Ruleset { tables: vec![table] });
//! written.writers.push(Writers {
//!     set: "steer".to_owned(),
//!     accounts: vec!["atomos-link-agent".to_owned()],
//! });
//! let written = atomos_firewall_interface::file::read(written.json().as_bytes())?;
//! let passwd = "atomos-link-agent:x:990:990::/:/usr/sbin/nologin\n";
//! let (declaration, absent) = file::declaration(&written, passwd)?;
//! assert!(absent.is_empty());
//! assert!(declaration.set("steer").is_some_and(|set| set.writers.contains(&990)));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::collections::BTreeSet;
use std::time::Duration;

use atomos_firewall_interface::file::Written;
use atomos_netlink::nftables::sets::{Field, Flags, Key, Set};
use atomos_netlink::nftables::{TableFamily, TableName};
use atomos_ruleset::rules;
use atomos_terminal_text::Foreign;

use crate::declaration::{self, Declaration, Declared};

/// Why a declaration is not the owner's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The file is not of its form.
    #[error(transparent)]
    Form(#[from] atomos_firewall_interface::file::Error),
    /// A set whose key the owner has no field of the kernel's for.
    #[error("set {} has a key the owner does not declare", quoted(.0))]
    Key(String),
    /// What the declaration itself refuses.
    #[error(transparent)]
    Refused(#[from] declaration::Refusal),
}

/// A name of the file, quoted.
fn quoted(name: &str) -> String {
    Foreign::new(name.as_bytes()).quoted()
}

/// `written`'s declaration: every set of its table as the kernel is to hold
/// it, each set's writers the numbers `passwd` -- the text of
/// `/etc/passwd` -- gives their accounts; and the accounts it does not
/// have, each with its set: they grant nothing.
///
/// # Errors
///
/// [`Error`] where the file is not of its form, a set's key the owner does
/// not declare, and what [`Declaration::new`] refuses -- root among a
/// set's writers among it.
pub fn declaration(written: &Written, passwd: &str) -> Result<(Declaration, Vec<Absent>), Error> {
    written.checked()?;
    let table = written.table()?;
    let mut absent = Vec::new();
    let sets = table
        .sets
        .iter()
        .map(|set| {
            let accounts = written
                .writers
                .iter()
                .filter(|writers| writers.set == set.name)
                .flat_map(|writers| &writers.accounts);
            let writers = accounts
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
                set: kernel_set(set)?,
                writers,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let table = TableName {
        family: TableFamily::Inet,
        name: table.name.clone(),
    };
    Ok((Declaration::new(table, sets)?, absent))
}

/// `set`, as the kernel is to hold it: its key's fields, its flags -- the
/// flag `timeout` where it has a default timeout, as nftables gives it --,
/// its timeout, size and sweep.
///
/// # Errors
///
/// [`Error::Key`]: none of the ruleset's keys, all of which the owner
/// declares.
pub fn kernel_set(set: &rules::Set) -> Result<Set, Error> {
    let fields: &[Field] = match set.key {
        rules::Key::Ipv4 => &[Field::Ipv4],
        rules::Key::Ipv6 => &[Field::Ipv6],
        rules::Key::Ether => &[Field::Ether],
        rules::Key::Interface => &[Field::Interface],
        rules::Key::Ipv4AndPort => &[Field::Ipv4, Field::Port],
        rules::Key::Ipv6AndPort => &[Field::Ipv6, Field::Port],
    };
    let milliseconds = |count: u32| Duration::from_millis(count.into());
    Ok(Set {
        name: set.name.clone(),
        key: Key::new(fields.to_vec()).map_err(|_| Error::Key(set.name.clone()))?,
        flags: Flags {
            constant: set.constant,
            interval: set.interval,
            timeout: set.timeout.is_some(),
            dynamic: set.dynamic,
        },
        timeout: set.timeout.map(milliseconds),
        size: set.size,
        gc_interval: set.sweep.map(milliseconds),
    })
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
pub(crate) fn uid_of(passwd: &str, account: &str) -> Option<u32> {
    atomos_accounts::passwd::entries(passwd)
        .find(|entry| entry.name == account)
        .map(|entry| entry.uid)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_firewall_interface::file::{DIRECTORY, NAME, PLACE, Writers, Written, read};
    use atomos_netlink::nftables::TableFamily;
    use atomos_netlink::nftables::sets::Field;
    use atomos_ruleset::rules::{Key, Ruleset, Set, Table};

    use super::{Absent, Error, declaration};
    use crate::declaration::Refusal;

    /// A set's timeout and its sweep, in the milliseconds the file and
    /// the kernel's attributes say them in.
    const TIMEOUT: u32 = 600_000;
    const SWEEP: u32 = 60_000;

    const PASSWD: &str = "root:x:0:0::/root:/bin/sh\n\
                          atomos-link-agent:x:990:990::/:/usr/sbin/nologin\n\
                          atomos-node:x:991:991::/:/usr/sbin/nologin\n";

    fn sized(name: &str, key: Key) -> Set {
        let mut set = Set::new(name, key);
        set.size = Some(64);
        set
    }

    fn written(sets: Vec<Set>, writers: Vec<(&str, &[&str])>) -> Written {
        Written {
            ruleset: Ruleset {
                tables: vec![Table {
                    name: "atomos".to_owned(),
                    line: 0,
                    sets,
                    limits: Vec::new(),
                    counters: Vec::new(),
                    timeouts: Vec::new(),
                    chains: Vec::new(),
                }],
            },
            writers: writers
                .into_iter()
                .map(|(set, accounts)| Writers {
                    set: set.to_owned(),
                    accounts: accounts.iter().map(|&account| account.to_owned()).collect(),
                })
                .collect(),
        }
    }

    /// Verifies: REQ-FIREWALL-229. Technique: partition, a writer the
    /// image has and one it lacks, the declaration written and read back.
    /// Oracle: specification, the file's form.
    /// A declaration written reads back as itself, declares every set of
    /// its table as the kernel is to hold it, and resolves its writers by
    /// their accounts: an account the image has its number, one it lacks
    /// nothing, said with its set.
    #[test]
    fn a_declaration_written_reads_back_and_resolves_its_writers_by_account() {
        let mut attested = sized("attested", Key::Ipv4AndPort);
        attested.timeout = Some(TIMEOUT);
        attested.sweep = Some(SWEEP);
        let mut blocked = Set::new("blocked", Key::Ipv4);
        blocked.interval = true;
        let written = written(
            vec![attested, sized("pods_own", Key::Ipv4), blocked],
            vec![
                ("attested", &["atomos-link-agent", "atomos-scanner"]),
                ("pods_own", &["atomos-node"]),
            ],
        );
        let read = read(written.json().as_bytes()).expect("read");
        assert_eq!(read, written);
        let (declaration, absent) = declaration(&read, PASSWD).expect("declared");
        assert_eq!(declaration.table().family, TableFamily::Inet);
        assert_eq!(declaration.table().name, "atomos");
        let attested = declaration.set("attested").expect("declared");
        assert_eq!(attested.writers.iter().copied().collect::<Vec<_>>(), [990]);
        assert_eq!(attested.set.key.fields(), [Field::Ipv4, Field::Port]);
        assert!(attested.set.flags.timeout && !attested.set.flags.interval);
        assert_eq!(
            attested.set.timeout,
            Some(Duration::from_millis(TIMEOUT.into()))
        );
        assert_eq!(
            attested.set.gc_interval,
            Some(Duration::from_millis(SWEEP.into()))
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
                .is_some_and(|set| set.set.flags.interval && set.writers.is_empty())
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

    /// Verifies: REQ-FIREWALL-229. Technique: partition, what the
    /// declaration refuses of a file of the form. Oracle: specification,
    /// the declaration's refusals.
    /// Root as a writer, writers of a set of ranges, and a set whose
    /// timeout the kernel would not keep are each refused, said.
    #[test]
    fn what_the_declaration_refuses_of_a_file_of_the_form_is_said() {
        assert_eq!(
            declaration(
                &written(vec![sized("steer", Key::Ipv4)], vec![("steer", &["root"])]),
                PASSWD
            ),
            Err(Error::Refused(Refusal::Root("steer".to_owned())))
        );
        let mut ranges = sized("steer", Key::Ipv4);
        ranges.interval = true;
        assert_eq!(
            declaration(
                &written(vec![ranges], vec![("steer", &["atomos-node"])]),
                PASSWD
            ),
            Err(Error::Refused(Refusal::Unwritable("steer".to_owned())))
        );
        let mut constant = sized("fixed", Key::Ipv4);
        constant.constant = true;
        constant.timeout = Some(1_000);
        assert_eq!(
            declaration(&written(vec![constant], Vec::new()), PASSWD),
            Err(Error::Refused(Refusal::Flags("fixed".to_owned())))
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
        let gateway = read(&seed("gateway.json")).expect("read");
        let (declaration, absent) = declaration(&gateway, PASSWD).expect("declared");
        assert_eq!(absent, []);
        assert_eq!(
            declaration.sets().count(),
            gateway.table().expect("one table").sets.len()
        );
        assert_eq!(
            super::declaration(&read(&seed("refused.json")).expect("read"), PASSWD),
            Err(Error::Refused(Refusal::Unwritable("steer".to_owned())))
        );
        assert_eq!(PLACE, format!("/etc/{DIRECTORY}/{NAME}"));
    }
}

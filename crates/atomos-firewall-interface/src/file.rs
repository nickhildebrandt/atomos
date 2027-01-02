// SPDX-License-Identifier: Apache-2.0

//! The build's declaration as a file: JSON at [`PLACE`], written by the
//! `firewall` module of the build ([`Written::json`]) and read by one
//! function ([`read`]) -- the owner's at its start, the Network Manager's
//! where it explains a packet's fate -- so that there is one form and one
//! reader.
//!
//! The declaration is the ruleset whole, as `atomos_ruleset`'s value
//! (roadmap M21.57): the one table the owner loads, its sets, limits,
//! counters, timeout policies and chains; and the sets a program may ask
//! the owner to change, each with the accounts whose programs may ask. An
//! account is named, never numbered: an image's numbers are given as its
//! accounts are made, so the build cannot know them, and the owner resolves
//! each against `/etc/passwd` at its start.
//!
//! **Read strictly and bounded** (§7, the fuzz target
//! `read_firewall_declaration`): at most [`LONGEST`] bytes, every field the
//! form's and each once -- a field it does not know, one missing or of
//! another type refuses the file --; one table, at most [`MOST_SETS`] sets,
//! a set written by programs one the table declares and no constant one,
//! at most [`MOST_WRITERS`] accounts a set, each an account's name as
//! passwd(5) holds one.
//!
//! ```
//! use atomos_firewall_interface::file::{self, Writers, Written};
//! use atomos_ruleset::rules::{Key, Ruleset, Set, Table};
//!
//! let table = Table {
//!     name: "atomos".to_owned(),
//!     line: 0,
//!     sets: vec![Set::new("steer", Key::Ipv4)],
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
//! assert_eq!(file::read(written.json().as_bytes())?, written);
//! # Ok::<(), file::Error>(())
//! ```

use std::collections::BTreeSet;

use atomos_ruleset::rules::{Ruleset, Table};
use atomos_terminal_text::Foreign;
use serde::{Deserialize, Serialize};

/// The program's configuration directory (`ConfigurationDirectory=` of
/// its unit, systemd.exec(5)), under `/etc`, which systemd names to the
/// program as `CONFIGURATION_DIRECTORY`.
pub const DIRECTORY: &str = "atomos-firewall";

/// The declaration's file in [`DIRECTORY`].
pub const NAME: &str = "declaration.json";

/// Where an image holds the build's declaration: written by the build,
/// read by the owner at its start -- one path for both, the ruleset's
/// crate's ([`atomos_ruleset::FILE`]), [`NAME`] in [`DIRECTORY`].
pub const PLACE: &str = atomos_ruleset::FILE;

/// The longest file read: 8 MiB -- a router's ruleset, the largest the
/// build writes, is under a tenth of it.
pub const LONGEST: usize = 8 << 20;

/// The most sets the table declares.
pub const MOST_SETS: usize = 1024;

/// The most accounts one set names as its writers.
pub const MOST_WRITERS: usize = 16;

/// The longest account's name, as useradd(8) takes one.
const LONGEST_ACCOUNT: usize = 32;

/// The declaration, as the file holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Written {
    /// The ruleset: the one table atomos's owner loads.
    pub ruleset: Ruleset,
    /// The sets programs may ask the owner to change, each with its
    /// writers.
    pub writers: Vec<Writers>,
}

/// A set programs may ask the owner to change, and whose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Writers {
    /// The set's name, one the table declares.
    pub set: String,
    /// The accounts whose programs may ask for its elements.
    pub accounts: Vec<String>,
}

/// Why a file is no declaration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Longer than [`LONGEST`].
    #[error("the declaration is longer than {LONGEST} bytes")]
    Long,
    /// No JSON of the form: what the JSON reader said, a control or an
    /// escape of the file's that it quotes escaped.
    #[error("the declaration is not of its form: {0}")]
    Malformed(String),
    /// No table, or more than one.
    #[error("the declaration's ruleset holds {0} tables, not the one the owner loads")]
    Tables(usize),
    /// More than [`MOST_SETS`] sets.
    #[error("the declaration declares more than {MOST_SETS} sets")]
    Sets,
    /// Writers of a set the table does not declare, of a constant one, or
    /// of one named twice.
    #[error("set {} is no set of the table programs may write, or is named twice", quoted(.0))]
    Unwritable(String),
    /// More than [`MOST_WRITERS`] writers, an account named twice, or a
    /// name no account has.
    #[error(
        "set {} names its writers otherwise than by up to {MOST_WRITERS} accounts, each once",
        quoted(.0)
    )]
    Writers(String),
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
    /// `ruleset`, declared with no set programs may write.
    #[must_use]
    pub fn of(ruleset: Ruleset) -> Self {
        Self {
            ruleset,
            writers: Vec::new(),
        }
    }

    /// The declaration as its file holds it: JSON, indented, ended by a
    /// line feed.
    #[must_use]
    pub fn json(&self) -> String {
        // Strings, numbers, lists and maps of strings alone: JSON takes
        // each, and there is no failure to say.
        let mut text = atomos_json::to_string_pretty(self).unwrap_or_default();
        text.push('\n');
        text
    }

    /// The one table the ruleset holds.
    ///
    /// # Errors
    ///
    /// [`Error::Tables`]: it holds none, or more.
    pub fn table(&self) -> Result<&Table, Error> {
        match self.ruleset.tables.as_slice() {
            [table] => Ok(table),
            tables => Err(Error::Tables(tables.len())),
        }
    }

    /// Every part the form bounds, checked.
    ///
    /// # Errors
    ///
    /// [`Error`], the first part out of the form.
    pub fn checked(&self) -> Result<(), Error> {
        let table = self.table()?;
        if table.sets.len() > MOST_SETS {
            return Err(Error::Sets);
        }
        let mut named = BTreeSet::new();
        for writers in &self.writers {
            let writable = table
                .sets
                .iter()
                .any(|set| set.name == writers.set && !set.constant);
            if !writable || !named.insert(writers.set.as_str()) {
                return Err(Error::Unwritable(writers.set.clone()));
            }
            let accounts = writers.accounts.iter().collect::<BTreeSet<_>>();
            if writers.accounts.len() > MOST_WRITERS
                || accounts.len() != writers.accounts.len()
                || !writers.accounts.iter().all(|account| is_account(account))
            {
                return Err(Error::Writers(writers.set.clone()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use atomos_ruleset::rules::{Key, Ruleset, Set, Table};
    use proptest::prelude::{any, proptest};

    use super::{Error, LONGEST, MOST_SETS, MOST_WRITERS, Writers, Written, read};

    fn table(sets: Vec<Set>) -> Table {
        Table {
            name: "atomos".to_owned(),
            line: 0,
            sets,
            limits: Vec::new(),
            counters: Vec::new(),
            timeouts: Vec::new(),
            chains: Vec::new(),
        }
    }

    fn written(sets: Vec<Set>, writers: Vec<(&str, &[&str])>) -> Written {
        Written {
            ruleset: Ruleset {
                tables: vec![table(sets)],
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

    #[test]
    fn the_place_is_the_file_in_the_owner_s_configuration_directory() {
        // What the build writes is what systemd names to the owner: its
        // configuration directory under /etc, and the file's name in it.
        assert_eq!(
            super::PLACE,
            format!("/etc/{}/{}", super::DIRECTORY, super::NAME)
        );
    }

    /// Verifies: REQ-FIREWALL-229. Technique: round trip, a declaration of
    /// a ruleset and a set's writers written and read back. Oracle:
    /// specification, the file's form.
    #[test]
    fn a_declaration_written_reads_back_as_itself() {
        let written = written(
            vec![
                Set::new("attested", Key::Ipv4AndPort),
                Set::new("blocked", Key::Ipv4),
            ],
            vec![("attested", &["atomos-link-agent", "atomos-scanner"])],
        );
        let json = written.json();
        assert!(json.ends_with("}\n"));
        assert_eq!(read(json.as_bytes()), Ok(written));
    }

    /// Verifies: REQ-FIREWALL-229. Technique: partition, each part the
    /// form bounds; boundary, the longest file, the most sets and writers.
    /// Oracle: specification, the file's form.
    /// A file longer than its bound, no JSON of the form, a ruleset of no
    /// table or of two, more sets than the bound, writers of a set the
    /// table does not declare, of a constant one or of one named twice, a
    /// writer twice, more writers than the bound and a name no account has
    /// are each refused, said.
    #[test]
    fn each_part_out_of_the_form_is_refused_said() {
        let refused = |written: Written| read(written.json().as_bytes());
        assert_eq!(read(&vec![b' '; LONGEST + 1]), Err(Error::Long));
        let text = written(Vec::new(), Vec::new())
            .json()
            .replace("\"writers\"", "\"writer\"");
        assert!(matches!(read(text.as_bytes()), Err(Error::Malformed(_))));
        let mut none = written(Vec::new(), Vec::new());
        none.ruleset.tables.clear();
        assert_eq!(refused(none), Err(Error::Tables(0)));
        let mut two = written(Vec::new(), Vec::new());
        two.ruleset.tables.push(table(Vec::new()));
        assert_eq!(refused(two), Err(Error::Tables(2)));
        let many: Vec<Set> = (0..=MOST_SETS)
            .map(|at| Set::new(format!("s{at}"), Key::Ipv4))
            .collect();
        assert_eq!(refused(written(many, Vec::new())), Err(Error::Sets));
        let mut constant = Set::new("fixed", Key::Ipv4);
        constant.constant = true;
        let sets = || vec![Set::new("steer", Key::Ipv4), constant.clone()];
        for set in ["absent", "fixed"] {
            assert_eq!(
                refused(written(sets(), vec![(set, &["atomos-node"])])),
                Err(Error::Unwritable(set.to_owned()))
            );
        }
        assert_eq!(
            refused(written(
                sets(),
                vec![("steer", &["atomos-node"]), ("steer", &["atomos-node"])]
            )),
            Err(Error::Unwritable("steer".to_owned()))
        );
        let crowd: Vec<String> = (0..=MOST_WRITERS).map(|at| format!("a{at}")).collect();
        let crowd: Vec<&str> = crowd.iter().map(String::as_str).collect();
        for accounts in [
            &["atomos-node", "atomos-node"][..],
            &crowd,
            &["Root"],
            &["a b"],
            &[""],
        ] {
            assert_eq!(
                refused(written(sets(), vec![("steer", accounts)])),
                Err(Error::Writers("steer".to_owned()))
            );
        }
        assert_eq!(
            Error::Unwritable("fixed".to_owned()).to_string(),
            "set \"fixed\" is no set of the table programs may write, or is named twice"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-FIREWALL-229. Technique: property, arbitrary
        /// bytes. Oracle: robustness -- the reader answers every input,
        /// refused or read, and never panics.
        #[test]
        fn any_bytes_are_answered(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = read(&bytes);
        }
    }
}

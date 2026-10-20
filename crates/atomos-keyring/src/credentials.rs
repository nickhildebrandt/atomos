// SPDX-License-Identifier: Apache-2.0

//! Which unit may have which entry of the vault, and which may keep one in
//! it (Q-115, Q-128): the table the build writes beside the image's units,
//! a file for each part of the image that asks, under [`TABLES`].
//!
//! A line is tab-separated:
//!
//! ```text
//! give\tssh.service\tssh_host_ed25519_key\tssh_host_ed25519_key
//! keep\tsshd-keygen.service\tssh_host_ed25519_key
//! ```
//!
//! `give` a unit a credential -- by the name its `LoadCredential=` asks for
//! it -- from an entry; `keep` an entry a unit hands the keyring, in the
//! machine's runtime vault. Names only, never a secret. Nothing not in the
//! table is given or kept, whoever asks.

use std::collections::{BTreeMap, BTreeSet};

/// Where the tables are: a file for each part of the image that asks.
pub const TABLES: &str = "/etc/atomos/credentials.d";

/// Which unit may have which entry, and which may keep one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Table {
    /// The entry each unit's credential is, by the unit and the credential's
    /// name.
    gives: BTreeMap<(String, String), String>,
    /// The entries each unit may keep.
    keeps: BTreeSet<(String, String)>,
}

/// A line of a table that is not one.
#[derive(Debug, thiserror::Error)]
#[error("{file}, line {line}: {why}")]
pub struct Malformed {
    /// The file it is in.
    pub file: String,
    /// Its number, from one.
    pub line: usize,
    /// What is wrong with it.
    pub why: String,
}

impl Table {
    /// The entry `unit` is given as its credential `credential`, if the table
    /// gives it one.
    #[must_use]
    pub fn given(&self, unit: &str, credential: &str) -> Option<&str> {
        self.gives
            .get(&(unit.to_owned(), credential.to_owned()))
            .map(String::as_str)
    }

    /// The units given an entry `which` says yes to, each once.
    pub fn units_given(&self, which: impl Fn(&str) -> bool) -> BTreeSet<&str> {
        self.gives
            .iter()
            .filter(|(_, entry)| which(entry))
            .map(|((unit, _), _)| unit.as_str())
            .collect()
    }

    /// Whether `unit` may keep `entry`.
    #[must_use]
    pub fn keeps(&self, unit: &str, entry: &str) -> bool {
        self.keeps.contains(&(unit.to_owned(), entry.to_owned()))
    }

    /// Whether the table gives or keeps nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.gives.is_empty() && self.keeps.is_empty()
    }

    /// Every entry the table gives a unit.
    pub fn entries_given(&self) -> impl Iterator<Item = &str> {
        self.gives.values().map(String::as_str)
    }

    /// Adds the lines of one file, `file` its name for what it says.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a line that is not one of the two, names a unit, a
    /// credential or an entry no unit, credential or entry can be called, or
    /// gives one unit's credential twice.
    pub fn read(&mut self, file: &str, text: &str) -> Result<(), Malformed> {
        for (index, line) in text.lines().enumerate() {
            let malformed = |why: String| Malformed {
                file: file.to_owned(),
                line: index + 1,
                why,
            };
            // A line for a person: what wrote the table, and why.
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["give", unit, credential, entry] => {
                    unit_name(unit).map_err(malformed)?;
                    credential_name(credential).map_err(malformed)?;
                    atomos_vault::usable_name(entry)
                        .map_err(|error| malformed(error.to_string()))?;
                    let key = ((*unit).to_owned(), (*credential).to_owned());
                    if self.gives.insert(key, (*entry).to_owned()).is_some() {
                        return Err(malformed(format!(
                            "{unit}'s credential {credential} is given twice"
                        )));
                    }
                }
                ["keep", unit, entry] => {
                    unit_name(unit).map_err(malformed)?;
                    atomos_vault::usable_name(entry)
                        .map_err(|error| malformed(error.to_string()))?;
                    self.keeps.insert(((*unit).to_owned(), (*entry).to_owned()));
                }
                _ => {
                    return Err(malformed(
                        "a line is `give`, a unit, a credential and an entry, or `keep`, a \
                         unit and an entry, apart by tabs"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Whether `name` is a unit's name as systemd gives it: its letters, digits
/// and `:-_.\@`, and a type after its last dot.
fn unit_name(name: &str) -> Result<(), String> {
    let usable = !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b":-_.\\@".contains(&byte))
        && name
            .rsplit_once('.')
            .is_some_and(|(stem, kind)| !stem.is_empty() && !kind.is_empty());
    if usable {
        Ok(())
    } else {
        Err(format!("{name:?} is no unit's name"))
    }
}

/// Whether `name` is a credential's name as systemd takes one: printable
/// ASCII without a slash, and not `.` or `..`.
fn credential_name(name: &str) -> Result<(), String> {
    let usable = !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'/');
    if usable {
        Ok(())
    } else {
        Err(format!("{name:?} is no credential's name"))
    }
}

#[cfg(test)]
mod tests {
    use super::Table;

    #[test]
    fn a_table_says_who_is_given_and_who_keeps_what() {
        let mut table = Table::default();
        table
            .read(
                "ssh",
                "# Written by atomos: the host key.\n\
                 give\tssh.service\tssh_host_ed25519_key\tssh_host_ed25519_key\n\
                 keep\tsshd-keygen.service\tssh_host_ed25519_key\n\n",
            )
            .expect("a table");
        assert_eq!(
            table.given("ssh.service", "ssh_host_ed25519_key"),
            Some("ssh_host_ed25519_key")
        );
        assert_eq!(table.given("sshd.service", "ssh_host_ed25519_key"), None);
        assert_eq!(table.given("ssh.service", "another"), None);
        assert!(table.keeps("sshd-keygen.service", "ssh_host_ed25519_key"));
        assert!(!table.keeps("ssh.service", "ssh_host_ed25519_key"));
        assert!(!table.is_empty());
        assert_eq!(
            table.entries_given().collect::<Vec<_>>(),
            ["ssh_host_ed25519_key"]
        );
    }

    #[test]
    fn a_line_that_is_none_of_them_is_refused_where_it_is() {
        for (text, why) in [
            ("give\tssh.service\tkey", "a line is"),
            ("take\tssh.service\tkey", "a line is"),
            ("give\tssh\tkey\tkey", "no unit's name"),
            ("give\t/ssh.service\tkey\tkey", "no unit's name"),
            ("give\tssh.service\ta/b\tkey", "no credential's name"),
            ("give\tssh.service\t..\tkey", "no credential's name"),
            ("give\tssh.service\tkey\tKey", "not a usable entry name"),
            ("keep\tunit.service\t\u{e9}", "not a usable entry name"),
            (
                "give\ta.service\tk\tx\ngive\ta.service\tk\ty",
                "given twice",
            ),
        ] {
            let error = Table::default().read("ssh", text).expect_err("refused");
            assert!(error.to_string().starts_with("ssh, line "), "{error}");
            assert!(error.to_string().contains(why), "{text:?}: {error}");
        }
    }
}

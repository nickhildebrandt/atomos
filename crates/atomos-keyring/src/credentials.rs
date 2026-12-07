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
//! machine's runtime vault; `issue` a unit a server's certificate and its
//! key, as two credentials, for the names after them, apart by commas
//! (Q-263):
//!
//! ```text
//! issue\tchrony.service\tnts.pem\tnts.key\tgw.office.example.com,gw.lan.office.example.com
//! ```
//!
//! and `clients` a unit the client intermediate of an app (Q-180, Q-181):
//! its certificate, and its key where a second credential is named -- `-`
//! where it is not, for whoever only checks what it signed:
//!
//! ```text
//! clients\tcaddy.service\tclients_notes.pem\t-\tnotes
//! clients\tnotes.service\tclients.pem\tclients.key\tnotes
//! ```
//!
//! and `postgres` a unit the certificate of the authority the machine's
//! PostgreSQL's clients are issued by (Q-264) -- which only checks what it
//! signed, so never its key:
//!
//! ```text
//! postgres\tatomos-postgresql.service\tclients.pem
//! ```
//!
//! Names only, never a secret. Nothing not in the table is given or kept,
//! whoever asks.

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
    /// The servers' certificates to issue: the entry each is given as, by
    /// the unit and the credential its certificate is -- and the names it
    /// is for.
    issues: BTreeMap<String, Vec<String>>,
    /// The apps whose client intermediate to issue.
    clients: BTreeSet<String>,
}

/// The entry a certificate the keyring issues for `unit` is given as, under
/// `credential`: a name with a slash in it, which no vault's entry can have.
#[must_use]
pub fn issued_as(unit: &str, credential: &str) -> String {
    format!("{ISSUED}{unit}/{credential}")
}

/// What the entries the keyring issues a server's certificate as begin with.
pub const ISSUED: &str = "issued/";

/// The entry the client intermediate of `app` is given as, its certificate:
/// a name with a slash in it, as [`issued_as`]'s.
#[must_use]
pub fn clients_as(app: &str) -> String {
    format!("{CLIENTS}{app}")
}

/// What the entries the keyring issues a client intermediate as begin with.
pub const CLIENTS: &str = "clients/";

/// The entry the certificate of the PostgreSQL clients' authority is given
/// as (Q-264): a name with a slash in it, and none [`clients_as`] makes, as
/// no app's name has one.
pub const POSTGRES_CLIENTS: &str = "postgres/clients";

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

    /// Whether the table gives or keeps nothing. Every certificate it
    /// issues and every client intermediate is given to a unit, so a table
    /// that gives nothing issues nothing either.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.gives.is_empty() && self.keeps.is_empty()
    }

    /// The apps whose client intermediate to issue, each once: what the
    /// entries [`clients_as`] names are issued for.
    pub fn clients(&self) -> impl Iterator<Item = &str> {
        self.clients.iter().map(String::as_str)
    }

    /// Every entry the table gives a unit.
    pub fn entries_given(&self) -> impl Iterator<Item = &str> {
        self.gives.values().map(String::as_str)
    }

    /// Each server's certificate to issue: the entries its certificate and
    /// its key are given as, and the names it is for.
    pub fn servers(&self) -> impl Iterator<Item = (&str, String, &[String])> {
        self.issues.iter().map(|(certificate, names)| {
            (
                certificate.as_str(),
                format!("{certificate}{KEY}"),
                names.as_slice(),
            )
        })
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
                    self.give(unit, credential, (*entry).to_owned())
                        .map_err(malformed)?;
                }
                ["issue", unit, certificate, key, names] => {
                    unit_name(unit).map_err(malformed)?;
                    credential_name(certificate).map_err(malformed)?;
                    credential_name(key).map_err(malformed)?;
                    let names: Vec<String> = names.split(',').map(str::to_owned).collect();
                    if let Some(bad) = names.iter().find(|name| !server_name(name)) {
                        return Err(malformed(format!("{bad:?} is no server's name")));
                    }
                    let entry = issued_as(unit, certificate);
                    for (credential, entry) in [
                        (*certificate, entry.clone()),
                        (*key, format!("{entry}{KEY}")),
                    ] {
                        self.give(unit, credential, entry).map_err(malformed)?;
                    }
                    self.issues.insert(entry, names);
                }
                ["clients", unit, certificate, key, app] => {
                    unit_name(unit).map_err(malformed)?;
                    credential_name(certificate).map_err(malformed)?;
                    if *key != "-" {
                        credential_name(key).map_err(malformed)?;
                    }
                    if app.contains('.') || !server_name(app) {
                        return Err(malformed(format!("{app:?} is no app's name")));
                    }
                    let entry = clients_as(app);
                    let mut given = vec![(*certificate, entry.clone())];
                    if *key != "-" {
                        given.push((*key, format!("{entry}{KEY}")));
                    }
                    for (credential, entry) in given {
                        self.give(unit, credential, entry).map_err(malformed)?;
                    }
                    self.clients.insert((*app).to_owned());
                }
                ["postgres", unit, certificate] => {
                    unit_name(unit).map_err(malformed)?;
                    credential_name(certificate).map_err(malformed)?;
                    self.give(unit, certificate, POSTGRES_CLIENTS.to_owned())
                        .map_err(malformed)?;
                }
                ["keep", unit, entry] => {
                    unit_name(unit).map_err(malformed)?;
                    atomos_vault::usable_name(entry)
                        .map_err(|error| malformed(error.to_string()))?;
                    self.keeps.insert(((*unit).to_owned(), (*entry).to_owned()));
                }
                _ => {
                    return Err(malformed(
                        "a line is `give`, a unit, a credential and an entry, `keep`, a unit \
                         and an entry, `issue`, a unit, two credentials and names, or \
                         `clients`, a unit, a credential, another or `-`, and an app, or \
                         `postgres`, a unit and a credential, apart by tabs"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Table {
    /// `unit` given `entry` as its credential `credential` -- once.
    fn give(&mut self, unit: &str, credential: &str, entry: String) -> Result<(), String> {
        let given = (unit.to_owned(), credential.to_owned());
        if self.gives.insert(given, entry).is_some() {
            return Err(format!("{unit}'s credential {credential} is given twice"));
        }
        Ok(())
    }
}

/// What the entry a server's key -- or a client intermediate's -- is given
/// as ends with, after its certificate's.
pub(crate) const KEY: &str = "/key";

/// Whether `name` is a server's name a certificate can be for: labels of
/// letters, digits and hyphens, apart by dots.
fn server_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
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
    fn a_table_is_empty_only_where_it_gives_and_keeps_nothing() {
        let mut table = Table::default();
        assert!(table.is_empty());
        table
            .read("comments", "# Written by atomos: nothing.\n\n")
            .expect("a table");
        assert!(table.is_empty());
        table
            .read("wifi", "keep\tNetworkManager.service\twifi_home\n")
            .expect("a table");
        assert!(!table.is_empty());
        assert_eq!(table.entries_given().count(), 0);
    }

    #[test]
    fn a_table_says_which_server_s_certificate_a_unit_is_issued() {
        let mut table = Table::default();
        table
            .read(
                "chrony",
                "issue\tchrony.service\tnts.pem\tnts.key\tgw.office.example.com,gw.lan.office.example.com\n",
            )
            .expect("a table");
        let certificate = table.given("chrony.service", "nts.pem").expect("given");
        let key = table.given("chrony.service", "nts.key").expect("given");
        assert!(certificate.starts_with(super::ISSUED), "{certificate}");
        assert_eq!(key, format!("{certificate}/key"));
        let servers: Vec<(String, String, Vec<String>)> = table
            .servers()
            .map(|(certificate, key, names)| (certificate.to_owned(), key, names.to_vec()))
            .collect();
        assert_eq!(
            servers,
            [(
                certificate.to_owned(),
                key.to_owned(),
                vec![
                    "gw.office.example.com".to_owned(),
                    "gw.lan.office.example.com".to_owned()
                ]
            )]
        );
        for (line, why) in [
            (
                "issue\tchrony.service\tnts.pem\tnts.key\tgw..example.com\n",
                "no server's name",
            ),
            (
                "issue\tchrony.service\tnts.pem\tnts.key\t-gw.example.com\n",
                "no server's name",
            ),
            (
                "issue\tchrony.service\tnts.pem\tnts.pem\tgw.example.com\n",
                "given twice",
            ),
            (
                "issue\tchrony\tnts.pem\tnts.key\tgw.example.com\n",
                "no unit's name",
            ),
        ] {
            let refused = Table::default().read("t", line).expect_err("refused");
            assert!(refused.to_string().contains(why), "{line}: {refused}");
        }
    }

    #[test]
    fn a_table_says_whose_client_intermediate_a_unit_is_given() {
        let mut table = Table::default();
        table
            .read(
                "clients",
                "clients\tcaddy.service\tclients_notes.pem\t-\tnotes\n\
                 clients\tnotes.service\tclients.pem\tclients.key\tnotes\n",
            )
            .expect("a table");
        // The certificate to Caddy, which checks what it signed; and to the
        // app, with the key it signs with.
        let certificate = super::clients_as("notes");
        assert_eq!(
            table.given("caddy.service", "clients_notes.pem"),
            Some(certificate.as_str())
        );
        assert_eq!(table.given("caddy.service", "-"), None);
        assert_eq!(
            table.given("notes.service", "clients.pem"),
            Some(certificate.as_str())
        );
        assert_eq!(
            table.given("notes.service", "clients.key"),
            Some(format!("{certificate}/key").as_str())
        );
        assert_eq!(table.clients().collect::<Vec<_>>(), ["notes"]);
        assert!(!table.is_empty());
        for (line, why) in [
            (
                "clients\tcaddy.service\tc.pem\t-\tnotes.example\n",
                "no app's name",
            ),
            (
                "clients\tcaddy.service\tc.pem\t-\t-notes\n",
                "no app's name",
            ),
            (
                "clients\tcaddy.service\tc.pem\tc.pem\tnotes\n",
                "given twice",
            ),
            ("clients\tcaddy\tc.pem\t-\tnotes\n", "no unit's name"),
            (
                "clients\tcaddy.service\ta/b\t-\tnotes\n",
                "no credential's name",
            ),
        ] {
            let refused = Table::default().read("t", line).expect_err("refused");
            assert!(refused.to_string().contains(why), "{line}: {refused}");
        }
    }

    #[test]
    fn a_table_says_which_unit_checks_the_postgresql_clients() {
        let mut table = Table::default();
        table
            .read(
                "postgres",
                "postgres\tatomos-postgresql.service\tclients.pem\n",
            )
            .expect("a table");
        assert_eq!(
            table.given("atomos-postgresql.service", "clients.pem"),
            Some(super::POSTGRES_CLIENTS)
        );
        assert!(!table.is_empty());
        for (line, why) in [
            (
                "postgres\tatomos-postgresql\tclients.pem\n",
                "no unit's name",
            ),
            ("postgres\ta.service\ta/b\n", "no credential's name"),
            (
                "postgres\ta.service\tc.pem\npostgres\ta.service\tc.pem\n",
                "given twice",
            ),
            ("postgres\ta.service\tc.pem\tc.key\n", "a line is"),
        ] {
            let refused = Table::default().read("t", line).expect_err("refused");
            assert!(refused.to_string().contains(why), "{line}: {refused}");
        }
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

    proptest::proptest! {
        /// Whatever a table holds, it is read or refused at a line.
        #[test]
        fn any_table_is_read_or_refused(text in "((give|keep|[a-z]{0,6})(\t[^\t\n]{0,24}){0,5}\n?){0,5}") {
            let _ = Table::default().read("any", &text);
        }
    }
}

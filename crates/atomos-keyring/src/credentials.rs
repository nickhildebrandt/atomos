// SPDX-License-Identifier: Apache-2.0

//! Which unit may have which entry of the vault, and which may keep one in
//! it (Q-115, Q-128): the table the build writes beside the image's units,
//! a file for each part of the image that asks, under
//! [`atomos_vault::CREDENTIAL_TABLES`].
//!
//! A line is tab-separated:
//!
//! ```text
//! give\tatomos-ssh-host-key-agent.service\tssh_host_ed25519_key\tssh_host_ed25519_key
//! keep\tsshd-keygen.service\tssh_host_ed25519_key
//! ```
//!
//! `give` a unit a credential -- by the name its `LoadCredential=` asks for
//! it -- from an entry, never one of the CA's (`ca_`), which are issued
//! from and given to nobody; `take`, the same, where the unit's own program takes
//! it itself at the keyring's socket, as systemd would, rather than its
//! manager as it starts it -- the SSH host key agent's host key, which the
//! agent keeps across its own restarts, so that no restart asks a keyring
//! that has ended (the coordinator's ruling on speed-r15 D-1 (a),
//! 2026-12-31):
//!
//! ```text
//! take\tatomos-ssh-host-key-agent.service\tssh_host_ed25519_key\tssh_host_ed25519_key
//! ```
//!
//! `keep` an entry a unit hands the keyring, in the device vault; `issue`
//! a unit a server's certificate and its key, as two credentials, issued
//! from the machine's issuing intermediate the entry after them holds
//! (Q-485), for the names after it, apart by commas (Q-263):
//!
//! ```text
//! issue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw\tgw.office.example.com,gw.lan.office.example.com
//! ```
//!
//! `peer` a unit a router pair's member's certificate (decision 0128), its
//! key and the pair's authority's certificate -- the one the partner's
//! must chain to -- as three credentials, issued from the authority the
//! entry after them holds, for the names after it:
//!
//! ```text
//! peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\tpair_gw\tgw-a.office.example.com
//! ```
//!
//! and `pool` a unit the key a pool is encrypted with (Q-131, Q-369),
//! derived from the vault for the pool it names and stored nowhere:
//!
//! ```text
//! pool\tatomos-pool-key-data.service\tkey\tdata
//! ```
//!
//! and `persons` the login daemon the persons' records' key (decision 0316
//! as amended 2026-12-31), derived from the vault and stored nowhere, which
//! authenticates the manifest of every person's record on the machine:
//!
//! ```text
//! persons\tatomos-login.service\tpersons-records-key
//! ```
//!
//! A unit a template's -- `atomos-update-receive@.service`, whose instances
//! systemd starts one for each connection a socket accepts, each named for
//! its connection -- is given to every instance of it (decision 0098): an
//! instance is the template's unit file and nothing else. Only `give`
//! reaches an instance so; what an instance keeps, it keeps by its own name.
//!
//! Names only, never a secret. Nothing not in the table is given or kept,
//! whoever asks.

use std::collections::{BTreeMap, BTreeSet};

use atomos_error::said;

/// Which unit may have which entry, and which may keep one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Table {
    /// The entry each unit's credential is, by the unit and the credential's
    /// name.
    gives: BTreeMap<(String, String), String>,
    /// The credentials, among those given, that the unit's own program
    /// takes itself, by the unit and the credential's name.
    takes: BTreeSet<(String, String)>,
    /// The entries each unit may keep.
    keeps: BTreeSet<(String, String)>,
    /// The servers' certificates to issue: by the entry each is given as
    /// -- the unit and the credential its certificate is -- the vault entry
    /// of the issuing intermediate it is issued from and the names it is
    /// for.
    issues: BTreeMap<String, (String, Vec<String>)>,
    /// The pair members' certificates to issue: by the entry each is given
    /// as, the vault entry of the authority it is issued from and the names
    /// it is for.
    peers: BTreeMap<String, (String, Vec<String>)>,
}

/// The entry a certificate the keyring issues for `unit` is given as, under
/// `credential`: a name with a slash in it, which no vault's entry can have.
#[must_use]
pub fn issued_as(unit: &str, credential: &str) -> String {
    format!("{ISSUED}{unit}/{credential}")
}

/// What the entries the keyring issues a server's certificate as begin with.
pub const ISSUED: &str = "issued/";

/// What the entries a pool's key is given as begin with, the pool's name
/// after it: a name with a slash in it, which no vault's entry can have.
pub const POOL_KEY: &str = "pool/";

/// The entry the persons' records' key is given as: a name with a slash in
/// it, which no vault's entry can have.
pub const PERSONS_KEY: &str = "persons/records";

/// The entry the key of the pool `pool` is given as (Q-131).
#[must_use]
pub fn pool_key_as(pool: &str) -> String {
    format!("{POOL_KEY}{pool}")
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
    /// gives it one -- or gives its template one, where `unit` is an
    /// instance of a template's.
    #[must_use]
    pub fn given(&self, unit: &str, credential: &str) -> Option<&str> {
        let given = |unit: &str| {
            self.gives
                .get(&(unit.to_owned(), credential.to_owned()))
                .map(String::as_str)
        };
        given(unit).or_else(|| template_of(unit).and_then(|template| given(&template)))
    }

    /// The units given an entry `which` says yes to, each once.
    pub fn units_given(&self, which: impl Fn(&str) -> bool) -> BTreeSet<&str> {
        self.gives
            .iter()
            .filter(|(_, entry)| which(entry))
            .map(|((unit, _), _)| unit.as_str())
            .collect()
    }

    /// The units systemd gives a credential of the vault's as it starts
    /// them, each once: those a unit's own program takes itself
    /// ([`Table::taken`]) left out, and with them a unit given nothing
    /// else.
    #[must_use]
    pub fn units_started_with_a_secret(&self) -> BTreeSet<&str> {
        self.gives
            .keys()
            .filter(|given| !self.takes.contains(*given))
            .map(|(unit, _)| unit.as_str())
            .collect()
    }

    /// The units whose own program takes a credential itself, each once.
    #[must_use]
    pub fn units_taking(&self) -> BTreeSet<&str> {
        self.takes.iter().map(|(unit, _)| unit.as_str()).collect()
    }

    /// Whether `unit`'s own program takes its credential `credential`
    /// itself (`take`): asked as any user its unit runs as, never only as
    /// systemd's.
    #[must_use]
    pub fn taken(&self, unit: &str, credential: &str) -> bool {
        self.takes
            .contains(&(unit.to_owned(), credential.to_owned()))
    }

    /// Whether `unit` may keep `entry`.
    #[must_use]
    pub fn keeps(&self, unit: &str, entry: &str) -> bool {
        self.keeps.contains(&(unit.to_owned(), entry.to_owned()))
    }

    /// Whether some unit may keep `entry`: an entry of the device vault's,
    /// never of the vault the image carries.
    #[must_use]
    pub fn kept_entry(&self, entry: &str) -> bool {
        self.keeps.iter().any(|(_, kept)| kept == entry)
    }

    /// Whether the table gives or keeps nothing. Every certificate it
    /// issues is given to a unit, so a table
    /// that gives nothing issues nothing either.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.gives.is_empty() && self.keeps.is_empty()
    }

    /// Each server's certificate to issue: the entries its certificate and
    /// its key are given as, the vault entry of the issuing intermediate it
    /// is issued from, and the names it is for.
    pub fn servers(&self) -> impl Iterator<Item = Server<'_>> {
        self.issues
            .iter()
            .map(|(certificate, (issuing, names))| Server {
                certificate,
                key: format!("{certificate}{KEY}"),
                issuing,
                names,
            })
    }

    /// Each pair member's certificate to issue (decision 0128): the entries
    /// its certificate, its key and its authority's certificate are given
    /// as, the vault entry of the authority, and the names it is for.
    pub fn peers(&self) -> impl Iterator<Item = Peer<'_>> {
        self.peers
            .iter()
            .map(|(certificate, (authority, names))| Peer {
                unit: certificate
                    .strip_prefix(ISSUED)
                    .and_then(|issued| issued.rsplit_once('/'))
                    .map_or(certificate.as_str(), |(unit, _)| unit),
                certificate,
                key: format!("{certificate}{KEY}"),
                anchor: format!("{certificate}{ANCHOR}"),
                authority,
                names,
            })
    }

    /// A `give` line's -- a `take` line's where `taken` -- unit, credential
    /// and entry, added; where one is no name or the credential is given
    /// twice, why, as `malformed` says the line.
    fn hand(
        &mut self,
        taken: bool,
        [unit, credential, entry]: [&str; 3],
        malformed: &dyn Fn(String) -> Malformed,
    ) -> Result<(), Malformed> {
        unit_name(unit).map_err(|error| malformed(said(&error)))?;
        credential_name(credential).map_err(|error| malformed(said(&error)))?;
        atomos_vault::usable_name(entry).map_err(|error| malformed(said(&error)))?;
        // The CA's entries are issued from, and given to no unit: an
        // authority's key stays the keyring's.
        if entry.starts_with(CA) {
            return Err(malformed(format!(
                "{entry:?} is the CA's, which the keyring issues from and gives to no unit"
            )));
        }
        self.give(unit, credential, entry.to_owned())
            .map_err(|error| malformed(said(&error)))?;
        if taken {
            self.takes.insert((unit.to_owned(), credential.to_owned()));
        }
        Ok(())
    }

    /// `unit` given the key `entry` the keyring derives as its credential
    /// `credential`, each name held to what a unit and a credential can be
    /// called, as `malformed` says a line that is not.
    fn handed(
        &mut self,
        unit: &str,
        credential: &str,
        entry: String,
        malformed: &dyn Fn(String) -> Malformed,
    ) -> Result<(), Malformed> {
        unit_name(unit).map_err(|error| malformed(said(&error)))?;
        credential_name(credential).map_err(|error| malformed(said(&error)))?;
        self.give(unit, credential, entry)
            .map_err(|error| malformed(said(&error)))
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
                [verb @ ("give" | "take"), unit, credential, entry] => {
                    self.hand(*verb == "take", [*unit, *credential, *entry], &malformed)?;
                }
                ["issue", unit, certificate, key, issuing, names] => {
                    unit_name(unit).map_err(|error| malformed(said(&error)))?;
                    credential_name(certificate).map_err(|error| malformed(said(&error)))?;
                    credential_name(key).map_err(|error| malformed(said(&error)))?;
                    // The machine's issuing intermediate, and never a root:
                    // the project's is in no machine's vault (Q-485).
                    authority_named(
                        issuing,
                        (
                            atomos_pki::authority::ISSUING_ENTRY,
                            "machine's issuing intermediate",
                        ),
                        &malformed,
                    )?;
                    let names = host_names(names, &malformed)?;
                    let entry = issued_as(unit, certificate);
                    for (credential, entry) in [
                        (*certificate, entry.clone()),
                        (*key, format!("{entry}{KEY}")),
                    ] {
                        self.give(unit, credential, entry)
                            .map_err(|error| malformed(said(&error)))?;
                    }
                    self.issues.insert(entry, ((*issuing).to_owned(), names));
                }
                ["peer", unit, certificate, key, anchor, authority, names] => {
                    unit_name(unit).map_err(|error| malformed(said(&error)))?;
                    for credential in [certificate, key, anchor] {
                        credential_name(credential).map_err(|error| malformed(said(&error)))?;
                    }
                    // A pair's own authority, and never the project's root:
                    // the partner's certificate is whatever chains to it.
                    authority_named(
                        authority,
                        (atomos_pki::authority::PAIR_ENTRY, "router pair's authority"),
                        &malformed,
                    )?;
                    let names = host_names(names, &malformed)?;
                    let entry = issued_as(unit, certificate);
                    for (credential, entry) in [
                        (*certificate, entry.clone()),
                        (*key, format!("{entry}{KEY}")),
                        (*anchor, format!("{entry}{ANCHOR}")),
                    ] {
                        self.give(unit, credential, entry)
                            .map_err(|error| malformed(said(&error)))?;
                    }
                    self.peers.insert(entry, ((*authority).to_owned(), names));
                }
                ["pool", unit, credential, pool] => {
                    // A pool's name as the configuration gives one: the
                    // project's one name rule, one DNS label at most.
                    if !atomos_dns::name::is_name(pool, atomos_dns::name::LONGEST_LABEL) {
                        return Err(malformed(format!("{pool:?} is no pool's name")));
                    }
                    self.handed(unit, credential, pool_key_as(pool), &malformed)?;
                }
                ["persons", unit, credential] => {
                    self.handed(unit, credential, PERSONS_KEY.to_owned(), &malformed)?;
                }
                ["keep", unit, entry] => {
                    unit_name(unit).map_err(|error| malformed(said(&error)))?;
                    atomos_vault::usable_name(entry).map_err(|error| malformed(said(&error)))?;
                    self.keeps.insert(((*unit).to_owned(), (*entry).to_owned()));
                }
                _ => {
                    return Err(malformed(
                        "a line is `give` or `take`, a unit, a credential and an entry, `keep`, \
                         a unit and an entry, `issue`, a unit, two credentials, an entry and \
                         names, `peer`, a unit, three credentials, an entry and names, `pool`, a \
                         unit, a credential and a pool, or `persons`, a unit and a credential, \
                         apart by tabs"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// What the CA's vault entries begin with: the project's root's name, a
/// machine's issuing intermediate's (Q-485).
const CA: &str = "ca_";

/// A server's certificate the keyring issues (Q-263): the entries its
/// certificate and its key are given as, the vault entry of the machine's
/// issuing intermediate it is issued from, and the names it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server<'a> {
    /// The entry its certificate is given as.
    pub certificate: &'a str,
    /// The entry its key is given as.
    pub key: String,
    /// The vault entry of the issuing intermediate.
    pub issuing: &'a str,
    /// The names it is for.
    pub names: &'a [String],
}

/// The table the files in `directory` hold -- [`atomos_vault::CREDENTIAL_TABLES`]
/// --, read in the order of their names: an empty one where there is no
/// directory.
///
/// # Errors
///
/// [`Unread`] where the directory or a file in it cannot be read, or a
/// file holds a line that is not one ([`Malformed`]).
pub fn tables(directory: &std::path::Path) -> Result<Table, Unread> {
    let mut table = Table::default();
    let mut files: Vec<std::path::PathBuf> = match std::fs::read_dir(directory) {
        Ok(files) => files
            .map(|file| file.map(|file| file.path()))
            .collect::<Result<_, _>>()
            .map_err(Unread::Io)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(Unread::Io(error)),
    };
    files.sort();
    for file in files {
        let text = std::fs::read_to_string(&file).map_err(Unread::Io)?;
        table.read(&file.display().to_string(), &text)?;
    }
    Ok(table)
}

/// Why the tables were not read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The directory, or a file in it, could not be read.
    #[error("the tables at {} cannot be read", atomos_vault::CREDENTIAL_TABLES)]
    Io(#[source] std::io::Error),
    /// A line of one is none.
    #[error(transparent)]
    Malformed(#[from] Malformed),
}

/// A unit's credential given twice.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{unit}'s credential {credential} is given twice")]
pub struct GivenTwice {
    /// The unit.
    pub unit: String,
    /// The credential.
    pub credential: String,
}

/// A name that no unit or credential can be called.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unnamed {
    /// No unit's name.
    #[error("{name:?} is no unit's name")]
    Unit {
        /// The name.
        name: String,
    },
    /// No credential's name.
    #[error("{name:?} is no credential's name")]
    Credential {
        /// The name.
        name: String,
    },
}

impl Table {
    /// `unit` given `entry` as its credential `credential` -- once.
    fn give(&mut self, unit: &str, credential: &str, entry: String) -> Result<(), GivenTwice> {
        let given = (unit.to_owned(), credential.to_owned());
        if self.gives.insert(given, entry).is_some() {
            return Err(GivenTwice {
                unit: unit.to_owned(),
                credential: credential.to_owned(),
            });
        }
        Ok(())
    }
}

/// What the entry a server's key is given as ends with, after its
/// certificate's.
pub(crate) const KEY: &str = "/key";

/// What the entry a pair's authority's certificate is given as ends with,
/// after its member's certificate's.
pub(crate) const ANCHOR: &str = "/anchor";

/// A pair member's certificate the table asks the keyring to issue
/// (decision 0128).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer<'a> {
    /// The unit it is given to.
    pub unit: &'a str,
    /// The entry the certificate is given as.
    pub certificate: &'a str,
    /// The entry its key is given as.
    pub key: String,
    /// The entry the authority's certificate is given as.
    pub anchor: String,
    /// The vault entry of the authority it is issued from.
    pub authority: &'a str,
    /// The names it is for.
    pub names: &'a [String],
}

/// Whether `entry` is the vault entry of an authority the keyring issues
/// from, of the kind `(prefix, what)`: `what`, whose entries begin with
/// `prefix`. Where it is not, the line is `malformed`.
fn authority_named(
    entry: &str,
    (prefix, what): (&str, &str),
    malformed: &impl Fn(String) -> Malformed,
) -> Result<(), Malformed> {
    atomos_vault::usable_name(entry).map_err(|error| malformed(said(&error)))?;
    if entry.starts_with(prefix) {
        Ok(())
    } else {
        Err(malformed(format!(
            "{entry:?} is no {what}, whose entry begins with {prefix:?}"
        )))
    }
}

/// The names a certificate is issued for, apart by commas, each a host's
/// name; where one is not, the line is `malformed`.
fn host_names(
    names: &str,
    malformed: &impl Fn(String) -> Malformed,
) -> Result<Vec<String>, Malformed> {
    let names: Vec<String> = names.split(',').map(str::to_owned).collect();
    match names
        .iter()
        .find(|name| !atomos_dns::name::is_host_name(name))
    {
        Some(bad) => Err(malformed(format!("{bad:?} is no server's name"))),
        None => Ok(names),
    }
}

/// Whether `name` is a unit's name as systemd gives it: its letters, digits
/// and `:-_.\@`, and a type after its last dot.
pub(crate) fn unit_name(name: &str) -> Result<(), Unnamed> {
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
        Err(Unnamed::Unit {
            name: name.to_owned(),
        })
    }
}

/// Whether `name` is a credential's name, by the one grammar the build
/// writes it in ([`atomos_vault::usable_credential_name`]).
fn credential_name(name: &str) -> Result<(), Unnamed> {
    if atomos_vault::usable_credential_name(name) {
        Ok(())
    } else {
        Err(Unnamed::Credential {
            name: name.to_owned(),
        })
    }
}

/// The template `unit` is an instance of, where it is one: `name@.service`
/// of `name@instance.service`, an instance named by something.
fn template_of(unit: &str) -> Option<String> {
    let (name, rest) = unit.split_once('@')?;
    let (instance, kind) = rest.rsplit_once('.')?;
    (!name.is_empty() && !instance.is_empty()).then(|| format!("{name}@.{kind}"))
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
                 give\tatomos-ssh-host-key-agent.service\tssh_host_ed25519_key\tssh_host_ed25519_key\n\
                 keep\tsshd-keygen.service\tssh_host_ed25519_key\n\n",
            )
            .expect("a table");
        assert_eq!(
            table.given("atomos-ssh-host-key-agent.service", "ssh_host_ed25519_key"),
            Some("ssh_host_ed25519_key")
        );
        assert_eq!(table.given("ssh.service", "ssh_host_ed25519_key"), None);
        assert_eq!(
            table.given("atomos-ssh-host-key-agent.service", "another"),
            None
        );
        assert!(table.keeps("sshd-keygen.service", "ssh_host_ed25519_key"));
        // A template's entry is every instance's, and no other unit's.
        table
            .read(
                "updates",
                "give\tatomos-update-receive@.service\treceiver.key\treceiver_gw\n",
            )
            .expect("a table");
        assert_eq!(
            table.given(
                "atomos-update-receive@3-10.0.0.1:7443-10.0.0.9:50122.service",
                "receiver.key"
            ),
            Some("receiver_gw")
        );
        assert_eq!(
            table.given("atomos-update-receive@.service", "receiver.key"),
            Some("receiver_gw")
        );
        for stranger in [
            "atomos-update-receive.service",
            "atomos-update-receiver@3.service",
            "@3.service",
            "atomos-update-receive@3",
        ] {
            assert_eq!(table.given(stranger, "receiver.key"), None, "{stranger}");
        }
        assert_eq!(
            table.given("atomos-update-receive@3.service", "another"),
            None
        );
        assert!(!table.keeps("atomos-ssh-host-key-agent.service", "ssh_host_ed25519_key"));
        assert!(!table.is_empty());
    }

    /// Verifies: the SSH host key agent's own program takes its host key
    /// itself, and no other credential is taken but by systemd (the
    /// coordinator's ruling on speed-r15 D-1 (a), 2026-12-31). Technique:
    /// partition over the two verbs. Oracle: the table's form.
    #[test]
    fn a_credential_taken_is_given_and_said_taken_and_one_given_is_not() {
        let mut table = Table::default();
        table
            .read(
                "ssh",
                "take\tatomos-ssh-host-key-agent.service\tssh_host_ed25519_key\tssh_host_ed25519_key\n\
                 give\tatomos-time-serve.service\tnts.key\tnts\n",
            )
            .expect("a table");
        assert_eq!(
            table.given("atomos-ssh-host-key-agent.service", "ssh_host_ed25519_key"),
            Some("ssh_host_ed25519_key")
        );
        assert!(table.taken("atomos-ssh-host-key-agent.service", "ssh_host_ed25519_key"));
        assert!(!table.taken("atomos-ssh-host-key-agent.service", "another"));
        assert_eq!(
            table.given("atomos-time-serve.service", "nts.key"),
            Some("nts")
        );
        assert!(!table.taken("atomos-time-serve.service", "nts.key"));
        let twice = table
            .read(
                "again",
                "take\tatomos-ssh-host-key-agent.service\tssh_host_ed25519_key\tother\n",
            )
            .expect_err("given twice");
        assert!(
            twice.to_string().contains("is given twice"),
            "{}",
            atomos_error::said(&twice)
        );
    }

    /// Verifies: the tables of a directory read whole, none where there is
    /// no directory, and a directory that cannot be read refused, said:
    /// what the keyring reads at its start. Technique: partition. Oracle:
    /// `opendir(3)`, `ENOTDIR` for a file.
    #[test]
    fn the_tables_of_a_directory_are_read_whole_or_refused() {
        let directory = atomos_testkit::shallow::directory("tables").expect("a directory");
        let none = super::tables(&directory.path().join("none")).expect("no tables");
        assert!(none.is_empty(), "no directory, no tables");
        let file = directory.path().join("agent");
        std::fs::write(
            &file,
            "take\tatomos-ssh-host-key-agent.service\tssh_host_ed25519_key\tkey\n",
        )
        .expect("a table");
        let read = super::tables(directory.path()).expect("the tables");
        assert!(read.taken("atomos-ssh-host-key-agent.service", "ssh_host_ed25519_key"));
        assert!(matches!(super::tables(&file), Err(super::Unread::Io(_))));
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
        assert!(table.units_given(|_| true).is_empty());
    }

    #[test]
    fn a_table_says_which_server_s_certificate_a_unit_is_issued() {
        let mut table = Table::default();
        table
            .read(
                "atomos-time-serve",
                "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw\t\
                 gw.office.example.com,gw.lan.office.example.com\n",
            )
            .expect("a table");
        let certificate = table
            .given("atomos-time-serve.service", "nts.pem")
            .expect("given");
        let key = table
            .given("atomos-time-serve.service", "nts.key")
            .expect("given");
        assert!(certificate.starts_with(super::ISSUED), "{certificate}");
        assert_eq!(key, format!("{certificate}/key"));
        let servers: Vec<super::Server<'_>> = table.servers().collect();
        assert_eq!(
            servers,
            [super::Server {
                certificate,
                key: key.to_owned(),
                issuing: "ca_issuing_gw",
                names: &[
                    "gw.office.example.com".to_owned(),
                    "gw.lan.office.example.com".to_owned()
                ]
            }]
        );
        for (line, why) in [
            (
                "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw\t\
                 gw..example.com\n",
                "no server's name",
            ),
            (
                "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw\t\
                 -gw.example.com\n",
                "no server's name",
            ),
            (
                "issue\tatomos-time-serve.service\tnts.pem\tnts.pem\tca_issuing_gw\t\
                 gw.example.com\n",
                "given twice",
            ),
            (
                "issue\tatomos-time-serve\tnts.pem\tnts.key\tca_issuing_gw\tgw.example.com\n",
                "no unit's name",
            ),
            // Issued from a machine's intermediate alone, never a root.
            (
                "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_root\tgw.example.com\n",
                "no machine's issuing intermediate",
            ),
            (
                "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tpair_gw\tgw.example.com\n",
                "no machine's issuing intermediate",
            ),
            (
                "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tgw.example.com\n",
                "a line is",
            ),
            // The CA's entries are issued from, and given to no unit.
            (
                "give\tatomos-time-serve.service\tintermediate.pem\tca_issuing_gw\n",
                "the CA's",
            ),
        ] {
            let refused = Table::default().read("t", line).expect_err("refused");
            assert!(
                refused.to_string().contains(why),
                "{line}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    #[test]
    fn a_table_says_which_pair_member_s_certificate_a_unit_is_issued_and_from_where() {
        // Decision 0128: a member's certificate, its key and its pair's
        // authority's certificate, given as three credentials, issued from
        // the authority the vault entry holds.
        let mut table = Table::default();
        table
            .read(
                "kea-lan",
                "peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
                 pair_gw\tgw-a.lan.office.example.com\n",
            )
            .expect("a table");
        let unit = "atomos-kea@lan.service";
        let certificate = table.given(unit, "failover.pem").expect("given");
        assert!(certificate.starts_with(super::ISSUED), "{certificate}");
        assert_eq!(
            table.given(unit, "failover.key"),
            Some(format!("{certificate}/key").as_str())
        );
        assert_eq!(
            table.given(unit, "failover-authority.pem"),
            Some(format!("{certificate}/anchor").as_str())
        );
        let peers: Vec<super::Peer<'_>> = table.peers().collect();
        assert_eq!(
            peers,
            [super::Peer {
                unit,
                certificate,
                key: format!("{certificate}/key"),
                anchor: format!("{certificate}/anchor"),
                authority: "pair_gw",
                names: &["gw-a.lan.office.example.com".to_owned()],
            }]
        );
        // No server's certificate of the project's CA among them.
        assert_eq!(table.servers().count(), 0);
        for (line, why) in [
            (
                "peer\tatomos-kea@lan\tf.pem\tf.key\tf-a.pem\tpair_gw\tgw-a.example.com\n",
                "no unit's name",
            ),
            (
                "peer\ta.service\tf/pem\tf.key\tf-a.pem\tpair_gw\tgw-a.example.com\n",
                "no credential's name",
            ),
            (
                "peer\ta.service\tf.pem\tf.key\tf-a.pem\tpair gw\tgw-a.example.com\n",
                "pair gw",
            ),
            (
                "peer\ta.service\tf.pem\tf.key\tf-a.pem\tca_root\tgw-a.example.com\n",
                "no router pair's authority",
            ),
            (
                "peer\ta.service\tf.pem\tf.key\tf-a.pem\tpair_gw\tgw-a..example.com\n",
                "no server's name",
            ),
            (
                "peer\ta.service\tf.pem\tf.pem\tf-a.pem\tpair_gw\tgw-a.example.com\n",
                "given twice",
            ),
            (
                "peer\ta.service\tf.pem\tf.key\tpair_gw\tgw-a.example.com\n",
                "`peer`, a unit, three credentials, an entry and names",
            ),
        ] {
            let refused = Table::default().read("t", line).expect_err("refused");
            assert!(
                refused.to_string().contains(why),
                "{line}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    #[test]
    fn a_table_says_which_unit_loads_a_pool_s_key() {
        let mut table = Table::default();
        table
            .read("storage", "pool\tatomos-pool-key-data.service\tkey\tdata\n")
            .expect("a table");
        assert_eq!(
            table.given("atomos-pool-key-data.service", "key"),
            Some("pool/data")
        );
        assert_eq!(super::pool_key_as("data"), "pool/data");
        // A name of one DNS label, 63 characters, and none longer.
        let pool = |name: &str| format!("pool\ta.service\tkey\t{name}\n");
        Table::default()
            .read("t", &pool(&"a".repeat(63)))
            .expect("a pool's name of 63 characters");
        let longer = pool(&"a".repeat(64));
        for (line, why) in [
            (longer.as_str(), "no pool's name"),
            ("pool\tatomos-pool-key-data\tkey\tdata\n", "no unit's name"),
            ("pool\ta.service\ta/b\tdata\n", "no credential's name"),
            ("pool\ta.service\tkey\tData\n", "no pool's name"),
            ("pool\ta.service\tkey\tdata/srv\n", "no pool's name"),
            ("pool\ta.service\tkey\t-data\n", "no pool's name"),
            ("pool\ta.service\tkey\tdata-\n", "no pool's name"),
            ("pool\ta.service\tkey\t\n", "no pool's name"),
            (
                "pool\ta.service\tkey\tdata\npool\ta.service\tkey\tdata\n",
                "given twice",
            ),
            ("pool\ta.service\tkey\n", "a line is"),
        ] {
            let refused = Table::default().read("t", line).expect_err("refused");
            assert!(
                refused.to_string().contains(why),
                "{line}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-VAULT-363. Technique: partition. Oracle:
    /// specification: a `persons` line gives its unit the persons' records'
    /// key under its credential, an entry no vault holds; a line of another
    /// shape is refused where it is.
    #[test]
    fn a_table_says_which_unit_is_given_the_persons_records_key() {
        let mut table = Table::default();
        table
            .read(
                "desktop",
                "persons\tatomos-login.service\tpersons-records-key\n",
            )
            .expect("a table");
        assert_eq!(
            table.given("atomos-login.service", "persons-records-key"),
            Some(super::PERSONS_KEY)
        );
        assert!(atomos_vault::usable_name(super::PERSONS_KEY).is_err());
        for (line, why) in [
            ("persons\tatomos-login\tkey\n", "no unit's name"),
            ("persons\ta.service\ta/b\n", "no credential's name"),
            ("persons\ta.service\n", "a line is"),
            ("persons\ta.service\tkey\textra\n", "a line is"),
            (
                "persons\ta.service\tkey\npersons\ta.service\tkey\n",
                "is given twice",
            ),
        ] {
            let refused = Table::default().read("t", line).expect_err("refused");
            assert!(
                refused.to_string().contains(why),
                "{line}: {}",
                atomos_error::said(&refused)
            );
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
            ("give\tssh.service\ta:b\tkey", "no credential's name"),
            ("give\tssh.service\t%n\tkey", "no credential's name"),
            ("give\tssh.service\tkey\tKey", "not a usable entry name"),
            ("keep\tunit.service\t\u{e9}", "not a usable entry name"),
            (
                "give\ta.service\tk\tx\ngive\ta.service\tk\ty",
                "given twice",
            ),
        ] {
            let error = Table::default().read("ssh", text).expect_err("refused");
            assert!(
                error.to_string().starts_with("ssh, line "),
                "{}",
                atomos_error::said(&error)
            );
            assert!(
                error.to_string().contains(why),
                "{text:?}: {}",
                atomos_error::said(&error)
            );
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever a table holds, it is read or refused at a line.
        #[test]
        fn any_table_is_read_or_refused(text in "((give|keep|[a-z]{0,6})(\t[^\t\n]{0,24}){0,5}\n?){0,5}") {
            let _ = Table::default().read("any", &text);
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What the keyring issues rather than keeps (Q-201): the internal CA's
//! servers' intermediate, issued from the root the vault holds afresh at every
//! start -- nothing stored, nothing renewed by hand -- and given, with the
//! root's certificate, to the units the table says may have them. And the
//! authority the machine's PostgreSQL's clients are issued by (Q-264), its
//! own root, issued at every start as well, with the key derived from the
//! instance's root's that it has at every one (Q-279).
//!
//! Issued only where the table gives one of the CA's names to a unit: a
//! machine whose units ask for none of them makes no key for nobody.

use std::collections::BTreeMap;
use std::time::SystemTime;

use atomos_vault::Vault;
use atomos_vault::authority::{ENTRY, ROOT_CERTIFICATE, Root, SERVERS_CERTIFICATE, SERVERS_KEY};
use secrecy::{ExposeSecret as _, SecretBox};

use crate::credentials::Table;

/// What was issued, by the name a table gives it under, and when it ends.
#[derive(Debug, Default)]
pub struct Issued {
    given: BTreeMap<String, SecretBox<Vec<u8>>>,
    ends: Option<Ends>,
}

/// When the intermediate issued ends, and the root it was issued from: in
/// seconds since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ends {
    /// The servers' intermediate.
    pub intermediate: i64,
    /// The root.
    pub root: i64,
}

impl Issued {
    /// What was issued under `name`, if anything was.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&SecretBox<Vec<u8>>> {
        self.given.get(name)
    }

    /// Whether nothing was.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.given.is_empty()
    }

    /// When it ends; nothing where nothing was issued.
    #[must_use]
    pub fn ends(&self) -> Option<Ends> {
        self.ends
    }
}

/// The CA's names, as a table gives them.
const NAMES: [&str; 3] = [ROOT_CERTIFICATE, SERVERS_CERTIFICATE, SERVERS_KEY];

/// Whether `name` is one the keyring issues rather than finds in a vault: the
/// CA's, each server's certificate a table asks for (Q-263), and the
/// PostgreSQL clients' authority (Q-264).
#[must_use]
pub fn issues(name: &str) -> bool {
    NAMES.contains(&name)
        || name == crate::credentials::POSTGRES_CLIENTS
        || name.starts_with(crate::credentials::ISSUED)
}

/// Why the internal CA's could not be issued, in words for the journal.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The vault holds no root.
    #[error(
        "a unit is to be given the internal CA's intermediate, and the vault holds no root to \
         issue it from ({why}): the build of a machine that needs one makes it"
    )]
    Rootless {
        /// What the vault said.
        why: atomos_vault::Error,
    },
    /// The root cannot be read, or cannot issue.
    #[error("{why}")]
    Unissued {
        /// What the authority said.
        why: atomos_vault::authority::Error,
    },
}

/// What `table` asks the keyring to issue, issued from the root in `vault`,
/// at `now`: nothing where it asks for nothing.
///
/// # Errors
///
/// [`Error`], in words for the journal: the vault holds no root, or one
/// that cannot be read or issue.
pub fn issued(table: &Table, vault: &Vault, now: SystemTime) -> Result<Issued, Error> {
    issued_lasting(table, vault, now, crate::periods::Periods::SHIPPED.lasts)
}

/// [`issued`], the servers' intermediate lasting `lasts` seconds: the
/// periods the keyring keeps (Q-266).
///
/// # Errors
///
/// As [`issued`].
pub fn issued_lasting(
    table: &Table,
    vault: &Vault,
    now: SystemTime,
    lasts: i64,
) -> Result<Issued, Error> {
    if !table.entries_given().any(issues) {
        return Ok(Issued::default());
    }
    let entry = vault.get(ENTRY).map_err(|why| Error::Rootless { why })?;
    let unissued = |why| Error::Unissued { why };
    let root = Root::read(entry.expose_secret()).map_err(unissued)?;
    let servers = root.servers_lasting(now, lasts).map_err(unissued)?;
    let bytes = |text: &str| SecretBox::new(Box::new(text.as_bytes().to_vec()));
    let mut given = BTreeMap::from([
        (
            ROOT_CERTIFICATE.to_owned(),
            bytes(&root.certificate().map_err(unissued)?),
        ),
        (SERVERS_CERTIFICATE.to_owned(), bytes(servers.certificate())),
        (SERVERS_KEY.to_owned(), bytes(servers.key().expose_secret())),
    ]);
    // Each server's certificate, from the intermediate issued just now, for
    // as long as it lasts.
    for (certificate, key, names) in table.servers() {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let server = servers.server(&names, now).map_err(unissued)?;
        given.insert(certificate.to_owned(), bytes(server.certificate()));
        given.insert(key, bytes(server.key().expose_secret()));
    }
    // The PostgreSQL clients' authority, for the server that checks what it
    // signed: its certificate alone, as the key is the build machine's.
    if table
        .entries_given()
        .any(|entry| entry == crate::credentials::POSTGRES_CLIENTS)
    {
        let authority = root.postgres_clients(now).map_err(unissued)?;
        given.insert(
            crate::credentials::POSTGRES_CLIENTS.to_owned(),
            bytes(authority.certificate()),
        );
    }
    Ok(Issued {
        given,
        ends: Some(Ends {
            intermediate: servers.ends(),
            root: root.ends().map_err(unissued)?,
        }),
    })
}

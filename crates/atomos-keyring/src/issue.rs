// SPDX-License-Identifier: Apache-2.0

//! What the keyring issues rather than keeps (Q-201): the internal CA's
//! servers' intermediate, issued from the root the vault holds afresh at every
//! start -- nothing stored, nothing renewed by hand -- and given, with the
//! root's certificate, to the units the table says may have them. And each
//! app's client intermediate the table names (Q-180, Q-181), issued at every
//! start as well, with the key derived from the root's that it has at every
//! one (Q-279). And the authority the machine's PostgreSQL's clients are
//! issued by (Q-264), its own root, its key derived from the instance's
//! root's as well.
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
/// CA's, each server's certificate a table asks for (Q-263), and each app's
/// client intermediate (Q-180) -- and the PostgreSQL clients' authority
/// (Q-264).
#[must_use]
pub fn issues(name: &str) -> bool {
    NAMES.contains(&name)
        || name == crate::credentials::POSTGRES_CLIENTS
        || name.starts_with(crate::credentials::ISSUED)
        || name.starts_with(crate::credentials::CLIENTS)
}

/// What `table` asks the keyring to issue, issued from the root in `vault`,
/// at `now`: nothing where it asks for nothing.
///
/// # Errors
///
/// What is wrong, in words for the journal: the vault holds no root, or one
/// that cannot be read or issue.
pub fn issued(table: &Table, vault: &Vault, now: SystemTime) -> Result<Issued, String> {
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
) -> Result<Issued, String> {
    if !table.entries_given().any(issues) {
        return Ok(Issued::default());
    }
    let entry = vault.get(ENTRY).map_err(|error| {
        format!(
            "a unit is to be given the internal CA's intermediate, and the vault holds no root \
             to issue it from ({error}): `atomos vault ca` makes one"
        )
    })?;
    let root = Root::read(entry.expose_secret()).map_err(|error| error.to_string())?;
    let servers = root
        .servers_lasting(now, lasts)
        .map_err(|error| error.to_string())?;
    let bytes = |text: &str| SecretBox::new(Box::new(text.as_bytes().to_vec()));
    let mut given = BTreeMap::from([
        (
            ROOT_CERTIFICATE.to_owned(),
            bytes(&root.certificate().map_err(|error| error.to_string())?),
        ),
        (SERVERS_CERTIFICATE.to_owned(), bytes(servers.certificate())),
        (SERVERS_KEY.to_owned(), bytes(servers.key().expose_secret())),
    ]);
    // Each server's certificate, from the intermediate issued just now, for
    // as long as it lasts.
    for (certificate, key, names) in table.servers() {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let server = servers
            .server(&names, now)
            .map_err(|error| error.to_string())?;
        given.insert(certificate.to_owned(), bytes(server.certificate()));
        given.insert(key, bytes(server.key().expose_secret()));
    }
    // Each app's client intermediate: its certificate for whoever checks
    // what it signs, and its key for the app that signs.
    for app in table.clients() {
        let clients = root.clients(app, now).map_err(|error| error.to_string())?;
        let entry = crate::credentials::clients_as(app);
        given.insert(
            format!("{entry}{}", crate::credentials::KEY),
            bytes(clients.key().expose_secret()),
        );
        given.insert(entry, bytes(clients.certificate()));
    }
    // The PostgreSQL clients' authority, for the server that checks what it
    // signed: its certificate alone, as the key is the build machine's.
    if table
        .entries_given()
        .any(|entry| entry == crate::credentials::POSTGRES_CLIENTS)
    {
        let authority = root
            .postgres_clients(now)
            .map_err(|error| error.to_string())?;
        given.insert(
            crate::credentials::POSTGRES_CLIENTS.to_owned(),
            bytes(authority.certificate()),
        );
    }
    Ok(Issued {
        given,
        ends: Some(Ends {
            intermediate: servers.ends(),
            root: root.ends().map_err(|error| error.to_string())?,
        }),
    })
}

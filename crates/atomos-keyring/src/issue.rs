// SPDX-License-Identifier: Apache-2.0

//! What the keyring issues rather than keeps (Q-201): the internal CA's
//! servers' intermediate, issued from the root the vault holds afresh at every
//! start -- nothing stored, nothing renewed by hand -- and given, with the
//! root's certificate, to the units the table says may have them.
//!
//! Issued only where the table gives one of the CA's names to a unit: a
//! machine whose units ask for none of them makes no key for nobody.

use std::collections::BTreeMap;
use std::time::SystemTime;

use atomos_vault::Vault;
use atomos_vault::authority::{ENTRY, ROOT_CERTIFICATE, Root, SERVERS_CERTIFICATE, SERVERS_KEY};
use secrecy::{ExposeSecret as _, SecretBox};

use crate::credentials::Table;

/// What was issued, by the name a table gives it under, and when it is
/// valid.
#[derive(Debug, Default)]
pub struct Issued {
    given: BTreeMap<String, SecretBox<Vec<u8>>>,
    validity: Option<Validity>,
}

/// When the intermediate issued begins and ends, and when the root it was
/// issued from ends: in seconds since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    /// When the servers' intermediate begins.
    pub begins: i64,
    /// When it ends.
    pub ends: i64,
    /// When the root ends.
    pub root_ends: i64,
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

    /// When it is valid; nothing where nothing was issued.
    #[must_use]
    pub fn validity(&self) -> Option<Validity> {
        self.validity
    }
}

/// The CA's names, as a table gives them.
const NAMES: [&str; 3] = [ROOT_CERTIFICATE, SERVERS_CERTIFICATE, SERVERS_KEY];

/// Whether `name` is one the keyring issues rather than finds in a vault: the
/// CA's, and each server's certificate a table asks for (Q-263).
#[must_use]
pub fn issues(name: &str) -> bool {
    NAMES.contains(&name) || name.starts_with(crate::credentials::ISSUED)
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
    Ok(Issued {
        given,
        validity: Some(Validity {
            begins: servers.begins(),
            ends: servers.ends(),
            root_ends: root.ends().map_err(unissued)?,
        }),
    })
}

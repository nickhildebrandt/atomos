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

/// What was issued, by the name a table gives it under.
pub type Issued = BTreeMap<String, SecretBox<Vec<u8>>>;

/// The CA's names, as a table gives them.
const NAMES: [&str; 3] = [ROOT_CERTIFICATE, SERVERS_CERTIFICATE, SERVERS_KEY];

/// Whether `name` is one the keyring issues rather than finds in a vault.
#[must_use]
pub fn issues(name: &str) -> bool {
    NAMES.contains(&name)
}

/// What `table` asks the keyring to issue, issued from the root in `vault`,
/// at `now`: nothing where it asks for nothing.
///
/// # Errors
///
/// What is wrong, in words for the journal: the vault holds no root, or one
/// that cannot be read or issue.
pub fn issued(table: &Table, vault: &Vault, now: SystemTime) -> Result<Issued, String> {
    if !table.entries_given().any(issues) {
        return Ok(Issued::new());
    }
    let entry = vault.get(ENTRY).map_err(|error| {
        format!(
            "a unit is to be given the internal CA's intermediate, and the vault holds no root \
             to issue it from ({error}): `atomos vault ca` makes one"
        )
    })?;
    let root = Root::read(entry.expose_secret()).map_err(|error| error.to_string())?;
    let servers = root.servers(now).map_err(|error| error.to_string())?;
    let bytes = |text: &str| SecretBox::new(Box::new(text.as_bytes().to_vec()));
    Ok(Issued::from([
        (
            ROOT_CERTIFICATE.to_owned(),
            bytes(&root.certificate().map_err(|error| error.to_string())?),
        ),
        (SERVERS_CERTIFICATE.to_owned(), bytes(servers.certificate())),
        (SERVERS_KEY.to_owned(), bytes(servers.key().expose_secret())),
    ]))
}

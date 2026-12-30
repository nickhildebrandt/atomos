// SPDX-License-Identifier: Apache-2.0

//! How the vault opens, against the rest of the file (Q-123, Q-405): said
//! wherever something needs a vault, and written for something. Each way
//! is every target's: the TPM, a virtual machine's through its virtual TPM
//! (decision 0063), and the passphrase typed at the console.

use super::Anchor;
use crate::error::{Contradiction, Error};
use crate::schema::{Config, at as location};

/// Every check about the `vault` block.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    what_needs_a_vault_says_how_it_opens(path, config)?;
    a_vault_opens_for_something(path, config)?;
    Ok(())
}

/// What needs a vault, and where it is written: the first secret
/// referenced, the host key SSH keeps on a machine with a pool, a pool that
/// holds the backups, whose hub pulls with a key the vault keeps, or an
/// encrypted pool -- each kept in the vault, or given by it at boot.
fn need(config: &Config) -> Option<(&'static str, crate::error::Location, String)> {
    if let Some(first) = config.references().into_iter().next() {
        return Some((
            first.field,
            first.at,
            format!("vault:{} is read from the vault at boot", first.entry),
        ));
    }
    if let Some(ssh) = config
        .ssh
        .as_ref()
        .filter(|_| config.needs_a_vault_for_its_host_key())
    {
        return Some((
            "ssh",
            location(&ssh.users),
            "answers with a host key it keeps in the vault (Q-128)".to_owned(),
        ));
    }
    // The site's backups, not the machine's own state: `holds: [state]` keeps
    // nothing of the vault's.
    if let Some(holds) = config
        .pools
        .iter()
        .find_map(|pool| pool.holding(crate::schema::storage::Holds::Backups))
    {
        return Some((
            "pools.holds",
            location(holds),
            "pulls its site's backups with a key it keeps in the vault (Q-454)".to_owned(),
        ));
    }
    config
        .pools
        .iter()
        .find_map(|pool| pool.encrypted.as_ref().filter(|encrypted| encrypted.value))
        .map(|encrypted| {
            (
                "pools.encrypted",
                location(encrypted),
                "its key is the vault's, given at boot (decision 0054)".to_owned(),
            )
        })
}

/// Whatever needs a vault says how it opens, and nothing says it for the
/// file (D2 rung 5, D4): the way decides who can open the machine's secrets
/// -- its TPM, or whatever is typed at its console -- which is the file's
/// to say where a reader sees it.
fn what_needs_a_vault_says_how_it_opens(path: &str, config: &Config) -> Result<(), Error> {
    if config.vault.is_some() {
        return Ok(());
    }
    let Some((field, at, note)) = need(config) else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: "something here is kept in the vault, and nothing says how the vault opens"
            .to_owned(),
        primary: Anchor {
            file: None,
            location: at,
            field: field.to_owned(),
            note,
        },
        related: Vec::new(),
        remedy: "add `vault: { unlock: … }` and make the vault with `atomos vault init`: \
                 `tpm`, sealed to this machine's TPM -- a virtual machine's virtual TPM -- by \
                 atomos Setup when it installs it; or `passphrase`, typed at the console at \
                 every boot. There is no default: which one decides who can open this \
                 machine's secrets"
            .to_owned(),
    }
    .at())
}

/// A `vault` block nothing reads -- no secret referenced (the receiver's key
/// of a machine pushed to among them), no host key kept -- opens a vault for
/// nothing: a field that does nothing, refused like every
/// other.
fn a_vault_opens_for_something(path: &str, config: &Config) -> Result<(), Error> {
    let Some(vault) = &config.vault else {
        return Ok(());
    };
    if need(config).is_some() {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: "the vault is said to open, and nothing references a secret in it".to_owned(),
        primary: Anchor {
            file: None,
            location: location(&vault.value.unlock),
            field: "vault.unlock".to_owned(),
            note: format!("{}: opened at every boot", vault.value.unlock.value.word()),
        },
        related: Vec::new(),
        remedy: "take the block out until a field references a secret with `vault:`, SSH on \
                 a machine with a pool keeps its host key in it, a pool holds the backups, a \
                 pool is encrypted, or administrators push versions to the machine; a vault \
                 opened for nothing is one more way in to keep"
            .to_owned(),
    }
    .at())
}

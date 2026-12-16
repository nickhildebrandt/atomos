// SPDX-License-Identifier: Apache-2.0

//! How the vault opens, against the rest of the file (Q-123, Q-405): said
//! wherever something needs a vault, written for something, and a way the
//! target can have.

use super::Anchor;
use crate::error::{Contradiction, Error};
use crate::schema::vault::Unlock;
use crate::schema::{Config, Target, at as location};

/// Every check about the `vault` block.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    what_needs_a_vault_says_how_it_opens(path, config)?;
    a_vault_opens_for_something(path, config)?;
    the_way_it_opens_is_the_targets(path, config)?;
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
    if let Some(ssh) = config.ssh.as_ref().filter(|_| config.keeps_its_host_key()) {
        return Some((
            "ssh",
            location(&ssh.users),
            "answers with a host key it keeps in the vault (Q-128)".to_owned(),
        ));
    }
    if let Some(holds) = config.pools.iter().find_map(|pool| pool.holds.as_ref()) {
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
/// file (D2 rung 5, D4): the one regular way, the TPM (Q-405), opens
/// nothing at boot until the installer seals a vault to it (M8.4), so a
/// default would build a machine whose host key is made anew at every boot,
/// whose clock falls back to plain NTP, whose encrypted pools never mount
/// and whose backup backs up nothing -- without a line that says so.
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
            location: at,
            field: field.to_owned(),
            note,
        },
        related: Vec::new(),
        remedy: "add `vault: { unlock: … }` and make the vault with `atomos vault init`: \
                 `passphrase`, typed at the console at every boot; `tpm`, sealed by the \
                 installer to this machine, for an installation; or `hypervisor`, the virtual \
                 machine's credential atomos.vault, for a VM. There is no default: which one \
                 decides who can open this machine's secrets, and a vault nothing opens at boot \
                 leaves what it holds out of reach of the machine that needs it"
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

/// `tpm` only where the installer seals it, `hypervisor` only where there is
/// one (Q-123, Q-120).
fn the_way_it_opens_is_the_targets(path: &str, config: &Config) -> Result<(), Error> {
    let Some(vault) = &config.vault else {
        return Ok(());
    };
    let unlock = &vault.value.unlock;
    let target = config.target_or_default();
    let (needs, why) = match unlock.value {
        Unlock::Passphrase => return Ok(()),
        Unlock::Tpm => (
            Target::Installation,
            "only the installer seals a key to a machine's TPM, and nothing installs a \
             virtual one",
        ),
        Unlock::Hypervisor => (
            Target::Vm,
            "only a virtual machine has a hypervisor to hand it a credential, and nothing \
             else is opened that way -- never as a fallback",
        ),
    };
    if target == needs {
        return Ok(());
    }
    let related = config
        .target
        .as_ref()
        .map(|written| Anchor {
            location: location(written),
            field: "target".to_owned(),
            note: format!("{}: this image's", written.value.word()),
        })
        .into_iter()
        .collect();
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the vault opens by {}, which a target of {} cannot{}",
            unlock.value.word(),
            target.word(),
            if config.target.is_none() {
                " (the default, as the file names none)"
            } else {
                ""
            }
        ),
        primary: Anchor {
            location: location(unlock),
            field: "vault.unlock".to_owned(),
            note: format!("{}: for target {} alone", unlock.value.word(), needs.word()),
        },
        related,
        remedy: format!(
            "{why}. Write `vault: {{ unlock: passphrase }}`, which any machine can be opened with"
        ),
    }
    .at())
}

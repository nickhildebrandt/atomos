// SPDX-License-Identifier: Apache-2.0

//! How the vault opens, against the rest of the file (Q-123): said once a
//! secret is referenced, and a way the target can have.

use super::Anchor;
use crate::error::{Contradiction, Error};
use crate::schema::vault::Unlock;
use crate::schema::{Config, Target, at as location};

/// Every check about the `vault` block.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    a_secret_says_how_the_vault_opens(path, config)?;
    an_encrypted_pool_says_how_the_vault_opens(path, config)?;
    a_vault_opens_for_something(path, config)?;
    the_way_it_opens_is_the_targets(path, config)?;
    Ok(())
}

/// A referenced secret is in a vault, and a vault nobody says how to open is
/// one the machine cannot open. No default: which way is a decision about who
/// can open this machine's secrets.
fn a_secret_says_how_the_vault_opens(path: &str, config: &Config) -> Result<(), Error> {
    if config.vault.is_some() {
        return Ok(());
    }
    let Some(first) = config.references().into_iter().next() else {
        return a_kept_host_key_says_how_the_vault_opens(path, config);
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: "a secret is referenced, and nothing says how the vault it is in opens".to_owned(),
        primary: Anchor {
            location: first.at,
            field: first.field.to_owned(),
            note: format!("vault:{} is read from the vault at boot", first.entry),
        },
        related: Vec::new(),
        remedy: "add `vault: { unlock: … }`: `passphrase`, typed at the console at every \
                 boot; `tpm`, sealed by the installer to this machine, for an installation; or \
                 `hypervisor`, the virtual machine's credential atomos.vault, for a VM. There is \
                 no default: which one decides who can open this machine's secrets"
            .to_owned(),
    }
    .at())
}

/// A machine with SSH and a pool keeps its host key in the vault's runtime
/// half (Q-128): made once, on its first boot, and the same on every boot
/// after -- which needs a vault, and a way it opens.
fn a_kept_host_key_says_how_the_vault_opens(path: &str, config: &Config) -> Result<(), Error> {
    let Some(ssh) = config.ssh.as_ref().filter(|_| config.keeps_its_host_key()) else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: "SSH is on and this machine has a pool, so its host key is made once and kept \
                  in the vault's runtime half, and nothing says how the vault opens"
            .to_owned(),
        primary: Anchor {
            location: location(&ssh.users),
            field: "ssh".to_owned(),
            note: "answers with a host key it keeps (Q-128)".to_owned(),
        },
        related: Vec::new(),
        remedy: "add `vault: { unlock: … }` and make the vault with `atomos vault init`: \
                 `passphrase`, typed at the console at every boot; `tpm`, sealed by the \
                 installer to this machine, for an installation; or `hypervisor`, the virtual \
                 machine's credential atomos.vault, for a VM. A host key made anew at every \
                 boot is one no client can tell from an attacker's"
            .to_owned(),
    }
    .at())
}

/// An encrypted pool's key is derived from the vault and given by the
/// keyring at boot (decision 0054): a vault, and a way it opens.
fn an_encrypted_pool_says_how_the_vault_opens(path: &str, config: &Config) -> Result<(), Error> {
    if config.vault.is_some() {
        return Ok(());
    }
    let Some(encrypted) = config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .find_map(|pool| pool.encrypted.as_ref().filter(|encrypted| encrypted.value))
    else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: "a pool is encrypted, and nothing says how the vault its key is derived from \
                  opens"
            .to_owned(),
        primary: Anchor {
            location: location(encrypted),
            field: "storage.pools.encrypted".to_owned(),
            note: "its key is the vault's, given at boot (decision 0054)".to_owned(),
        },
        related: Vec::new(),
        remedy: "add `vault: { unlock: … }` and make the vault with `atomos vault init`: \
                 `passphrase`, typed at the console at every boot, or `tpm`, sealed by the \
                 installer to this machine. There is no default: which one decides who can \
                 open this machine's pools"
            .to_owned(),
    }
    .at())
}

/// A `vault` block nothing reads -- no secret referenced, no host key kept --
/// opens a vault for nothing: a field that does nothing, refused like every
/// other.
fn a_vault_opens_for_something(path: &str, config: &Config) -> Result<(), Error> {
    let Some(vault) = &config.vault else {
        return Ok(());
    };
    let encrypts = config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .any(crate::schema::storage::Pool::is_encrypted);
    if !config.references().is_empty() || config.keeps_its_host_key() || encrypts {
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
                 a machine with a pool keeps its host key in it, or a pool is encrypted; a \
                 vault opened for nothing is one more way in to keep"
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
             network-booted machine or a virtual one",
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
        remedy: format!("{why}. Choose `passphrase`, which any machine can be opened with"),
    }
    .at())
}

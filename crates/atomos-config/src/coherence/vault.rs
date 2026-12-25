// SPDX-License-Identifier: Apache-2.0

//! How the vault opens, against the rest of the file (Q-123, Q-405): said
//! wherever something needs a vault, written for something, and a way the
//! target can have.

use super::Anchor;
use crate::error::{Contradiction, Error};
use crate::schema::networks::Served;
use crate::schema::vault::Unlock;
use crate::schema::{Config, Target, at as location};

/// Every check about the `vault` block.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    // First: a vault written for the front alone would be refused below as
    // opened for nothing, which sends the reader to the wrong line.
    dns_over_tls_is_served_where_the_intermediate_is_carried(path, config)?;
    what_needs_a_vault_says_how_it_opens(path, config)?;
    a_vault_opens_for_something(path, config)?;
    the_way_it_opens_is_the_targets(path, config)?;
    Ok(())
}

/// The resolver's front serves DNS over TLS only on a machine that carries
/// its issuing intermediate for its clock already (decision 0392 point 2,
/// as amended 2027-01-01; REQ-VAULT-365): the front's certificate is issued
/// from that intermediate, and no machine is issued one for the front
/// alone. A machine that serves the DNS of a network under the instance's
/// domain and the time of none -- its networks' `without` leaving `ntp`
/// out -- would serve DNS over TLS with nothing to issue its certificate
/// from: the keyring would give the front nothing, and the front would
/// stop at every start.
fn dns_over_tls_is_served_where_the_intermediate_is_carried(
    path: &str,
    config: &Config,
) -> Result<(), Error> {
    if crate::schema::vault::carries_issuing(config)
        || crate::schema::dns::served_names(config).is_none()
    {
        return Ok(());
    }
    // Every network that serves DNS here leaves the clock out: a network
    // this machine provides serves time unless its `without` names it.
    let Some((network, left_out)) = config
        .networks
        .iter()
        .filter(|network| network.serves(Served::Dns))
        .find_map(|network| {
            let left_out = network
                .without
                .iter()
                .find(|without| without.value == Served::Ntp)?;
            Some((network, left_out))
        })
    else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} is served DNS over TLS, and this machine carries no issuing intermediate to \
             issue its certificate from: it serves the time of no network",
            network.name.value
        ),
        primary: Anchor {
            file: None,
            location: location(left_out),
            field: "networks.without".to_owned(),
            note: "ntp: the clock left out, and with it the intermediate".to_owned(),
        },
        related: vec![Anchor {
            file: None,
            location: location(&network.role),
            field: "networks.role".to_owned(),
            note: "this machine serves DNS, and over TLS, on this network".to_owned(),
        }],
        remedy: format!(
            "serve the clock on {:?} too, taking `ntp` out of its `without`: the certificate of \
             DNS over TLS is issued from the intermediate a machine carries for its clock, and \
             none is carried for DNS over TLS alone (decision 0392 point 2) -- or leave its DNS \
             out as well, `without: [dns, ntp]`",
            network.name.value
        ),
    }
    .at())
}

/// What needs a vault, and where it is written: the first secret
/// referenced, the host key SSH keeps on a machine with a pool, a pool that
/// holds the backups, whose hub pulls with a key the vault keeps, or an
/// encrypted pool -- each kept in the vault, or given by it at boot.
fn need(config: &Config) -> Option<(&'static str, crate::error::Location, String)> {
    if let Some(first) = config.references().into_iter().next() {
        return Some((
            first.field.path(),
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
/// -- its TPM, whatever is typed at its console, or its hypervisor -- which
/// is the file's to say where a reader sees it.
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
                 `passphrase`, typed at the console at every boot; `tpm`, sealed to this \
                 machine's TPM by atomos Setup when it installs it; or `hypervisor`, the virtual \
                 machine's credential atomos.vault, for a VM. There is no default: which one \
                 decides who can open this machine's secrets"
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

/// `hypervisor` only where there is one (Q-123, Q-120); `tpm` on every
/// target, a virtual machine's through its virtual TPM (Q-405).
fn the_way_it_opens_is_the_targets(path: &str, config: &Config) -> Result<(), Error> {
    let Some(vault) = &config.vault else {
        return Ok(());
    };
    let unlock = &vault.value.unlock;
    let target = config.target.value;
    let why = match unlock.value {
        Unlock::Passphrase | Unlock::Tpm => return Ok(()),
        Unlock::Hypervisor if target.virtual_machine() => return Ok(()),
        Unlock::Hypervisor => {
            "only a virtual machine has a hypervisor to hand it a credential, and nothing \
             else is opened that way -- never as a fallback"
        }
    };
    let related = vec![Anchor {
        file: None,
        location: location(&config.target),
        field: "target".to_owned(),
        note: format!("{}: this image's", target.word()),
    }];
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the vault opens by {}, which a target of {} cannot",
            unlock.value.word(),
            target.word(),
        ),
        primary: Anchor {
            file: None,
            location: location(unlock),
            field: "vault.unlock".to_owned(),
            note: format!(
                "{}: for a virtual machine alone, target {} or {}",
                unlock.value.word(),
                Target::Vm.word(),
                Target::TestWorld.word()
            ),
        },
        related,
        remedy: format!(
            "{why}. Write `vault: {{ unlock: passphrase }}`, which any machine can be opened with"
        ),
    }
    .at())
}

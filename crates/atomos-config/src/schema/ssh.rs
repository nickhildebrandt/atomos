// SPDX-License-Identifier: Apache-2.0

//! Remote access over SSH.
//!
//! SSH is off unless this block exists. There are no hardening knobs here: the
//! configuration from master prompt section 20 — keys only, no root, no legacy
//! ciphers, no X11 forwarding — is not optional and therefore is not a field.
//!
//! Access is never inferred from the presence of keys on an account. A user is
//! allowed in because this block says so, and for no other reason. That is the
//! difference between a system where access is declared and one where it
//! accumulates.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

/// The SSH service.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ssh {
    /// The networks the service answers on. Naming none is a contradiction: a
    /// service reachable from nowhere is a service nobody asked for. Where the
    /// list itself was written, too, so that an empty one can be pointed at.
    pub reachable_from: Spanned<Vec<Spanned<String>>>,

    /// The accounts allowed in, and where each one's key comes from; where
    /// the list was written, for the same reason.
    pub users: Spanned<Vec<SshUser>>,
}

/// One account permitted to log in.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshUser {
    /// The account, which must exist under `users`.
    pub name: Spanned<String>,

    /// Where this account's key material comes from.
    pub keys: Spanned<KeySource>,
}

/// How an account's key material is obtained. Declared, never guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeySource {
    /// The public keys written on the account under `users.ssh_keys`.
    Declared,

    /// A pair is generated at build time, the first time; a later build uses
    /// the pair it finds in the key directory, so clients keep trusting the
    /// machine (decision 0013).
    ///
    /// The private key never enters the image and never enters the vault: the
    /// key directory beside the configuration holds the only copy. A private
    /// key inside the image would mean every machine built from this
    /// configuration carries the same one.
    Generate,
}

/// Check the block on its own terms. Whether the accounts exist is coherence,
/// and lives in [`crate::coherence`].
///
/// # Errors
///
/// Returns the first [`ConfigError::Invalid`] found.
pub(super) fn validate(path: &str, ssh: &Ssh) -> Result<(), ConfigError> {
    if ssh.reachable_from.value.is_empty() {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(&ssh.reachable_from),
            field: "ssh.reachable_from".to_owned(),
            problem: "no network named".to_owned(),
            expected: "at least one network the service answers on".to_owned(),
            found: "an empty list".to_owned(),
            remedy: "remove the ssh block to turn the service off; an empty list says it is on \
                     and unreachable, which is not a state anyone wants"
                .to_owned(),
        }
        .at());
    }
    super::once(
        path,
        &ssh.reachable_from.value,
        "ssh.reachable_from",
        "network",
    )?;

    if ssh.users.value.is_empty() {
        // The same shape the other way round: a server on, and nobody it lets
        // in. Worse than it looks, because the list is what becomes
        // `AllowUsers` -- with no names there is no such line, and sshd then
        // restricts no account by name at all.
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(&ssh.users),
            field: "ssh.users".to_owned(),
            problem: "no account named".to_owned(),
            expected: "at least one account that may log in".to_owned(),
            found: "an empty list".to_owned(),
            remedy: "name the accounts that may log in, or remove the ssh block to turn the \
                     service off; with no names, sshd would restrict no account at all"
                .to_owned(),
        }
        .at());
    }

    let mut seen: Vec<&str> = Vec::with_capacity(ssh.users.value.len());
    for user in &ssh.users.value {
        if seen.contains(&user.name.value.as_str()) {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(&user.name),
                field: "ssh.users.name".to_owned(),
                problem: "granted access twice".to_owned(),
                expected: "each account listed once".to_owned(),
                found: format!("{:?} again", user.name.value),
                remedy: "merge the two entries; if they disagree about `keys`, one of them is \
                         silently ignored"
                    .to_owned(),
            }
            .at());
        }
        seen.push(&user.name.value);
    }
    Ok(())
}

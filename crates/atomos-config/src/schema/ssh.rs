// SPDX-License-Identifier: Apache-2.0

//! Remote access over SSH, for the accounts this block names.
//!
//! This block is the one way into a machine by SSH that is built: absent, no
//! account logs in. The owner's default of 2026-12-16 -- the administrators'
//! shell on wherever a machine provides services or serves networks, off
//! elsewhere -- is one of short-lived certificates of the SSH CA (Q-392), and
//! comes with it (roadmap M18.11). An administrator's rights make no account
//! here (decision 0096). There are no hardening knobs here: the
//! configuration from master prompt section 20 — keys only, no root, no legacy
//! ciphers, no X11 forwarding — is not optional and therefore is not a field.
//!
//! Access is never inferred from the presence of keys on an account. A user is
//! allowed in because this block says so, and for no other reason. That is the
//! difference between a system where access is declared and one where it
//! accumulates.

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// The SSH service.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ssh {
    /// The networks the service answers on: an opening, so that absent,
    /// nothing reaches it -- and SSH that nothing reaches is a service nobody
    /// asked for, refused as a block that does nothing. Where the list itself
    /// was written, too, so that an empty one can be pointed at.
    #[serde(default = "reached_from_nowhere")]
    pub reachable_from: Spanned<Vec<Spanned<String>>>,

    /// The accounts allowed in, and where each one's key comes from; where
    /// the list was written, for the same reason.
    pub users: Spanned<Vec<SshUser>>,
}

impl Described for Ssh {
    const BLOCK: &'static Block = {
        let (reachable_from, users) = match None::<&Self> {
            Some(Self {
                reachable_from,
                users,
            }) => (Some(reachable_from), Some(users)),
            None => (None, None),
        };
        &Block {
            name: "Ssh",
            help: "The SSH service.",
            closed: true,
            fields: &[
                Field::of(
                    reachable_from,
                    "reachable_from",
                    Kind::Opening,
                    Absence::Nothing(
                        "none, and nothing reaches SSH -- an `ssh` block nothing reaches, refused \
                            as one that does nothing",
                    ),
                    "The networks the service answers on: an opening, so that absent, nothing \
                        reaches it -- and SSH that nothing reaches is a service nobody asked for, \
                        refused as a block that does nothing. Where the list itself was written, \
                        too, so that an empty one can be pointed at.",
                ),
                Field::of(
                    users,
                    "users",
                    Kind::List,
                    Absence::Refused("who logs in; SSH that lets nobody in is SSH off"),
                    "The accounts allowed in, and where each one's key comes from; where the list \
                        was written, for the same reason.",
                ),
            ],
        }
    };
}

/// One account permitted to log in.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshUser {
    /// The account, which must exist under `users` -- or root, which every
    /// image has.
    pub user: Spanned<String>,

    /// What it logs in with: public keys, each as a `.pub` file holds it,
    /// and [`GENERATE`] for a pair the build makes (Q-250). Declared here
    /// and nowhere else, so that what lets an account in is written where it
    /// is let in.
    pub keys: Spanned<Vec<Spanned<String>>>,
}

impl Described for SshUser {
    const BLOCK: &'static Block = {
        let (user, keys) = match None::<&Self> {
            Some(Self { user, keys }) => (Some(user), Some(keys)),
            None => (None, None),
        };
        &Block {
            name: "SshUser",
            help: "One account permitted to log in.",
            closed: true,
            fields: &[
                Field::of(
                    user,
                    "user",
                    Kind::Fact,
                    Absence::Refused("which account is let in"),
                    "The account, which must exist under `users` -- or root, which every image \
                        has.",
                ),
                Field::of(
                    keys,
                    "keys",
                    Kind::Fact,
                    Absence::Refused(
                        "its public keys, or `generate`; SSH is by key alone, and atomos cannot \
                            know a person's",
                    ),
                    "What it logs in with: public keys, each as a `.pub` file holds it, and \
                        `generate` for a pair the build makes (Q-250). Declared here and nowhere \
                        else, so that what lets an account in is written where it is let in.",
                ),
            ],
        }
    };
}

/// The word in `keys` for a pair the build makes, the first time; a later
/// build uses the pair it finds in the key directory, so clients keep
/// trusting the machine (decision 0013).
///
/// The private key never enters the image and never enters the vault: the
/// key directory beside the configuration holds the only copy. A private key
/// inside the image would mean every machine built from this configuration
/// carries the same one.
pub const GENERATE: &str = "generate";

/// Debian's unit that makes a machine's host key, on a boot that finds none,
/// and never at build time. It is `WantedBy=ssh.service`, so that is where
/// the ssh module enables it: the key exists before anything answers with
/// it. Where the vault keeps the key, it runs `atomos-keyring keep`: one of
/// atomos's programs in a unit not of atomos's name, which a measured image
/// tells where to keep its counters as it tells atomos's own units.
pub const KEYGEN: &str = "sshd-keygen.service";
/// The SSH server's unit, Debian's: the unit the ssh module enables and
/// changes, and the claims restart and ask about.
pub const SSH_UNIT: &str = "ssh.service";

/// How the kernel weighs [`SSH_UNIT`]'s processes when it picks what to
/// kill for the machine's memory (`OOMScoreAdjust=`): systemd's own 0, as
/// any process's. sshd takes its listener out of the killer's reach itself
/// (`oom_score_adj` -1000) and hands each connection the weight it started
/// with, so that a person's shell, and everything it runs, is the killer's
/// to take as any process's: at -1000, a person could drive the machine
/// into "no killable processes", the kernel's panic. Said in its unit
/// whatever its layer would weigh it at.
pub const SSH_CONNECTION_WEIGHT: i16 = 0;

impl SshUser {
    /// Whether the build makes this account a pair.
    #[must_use]
    pub fn generates(&self) -> bool {
        self.keys.value.iter().any(|key| key.value == GENERATE)
    }

    /// The public keys written for it, as written.
    pub fn declared(&self) -> impl Iterator<Item = &Spanned<String>> {
        self.keys.value.iter().filter(|key| key.value != GENERATE)
    }
}

/// What an `ssh` block that names no network is reached from: nowhere, written
/// nowhere.
fn reached_from_nowhere() -> Spanned<Vec<Spanned<String>>> {
    Spanned::new(Vec::new(), atomos_text_location::Location::UNKNOWN)
}

/// Check the block on its own terms. Whether the accounts exist is coherence,
/// and lives in [`crate::coherence`].
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, ssh: &Ssh) -> Result<(), Error> {
    if ssh.reachable_from.value.is_empty() {
        let written = ssh.reachable_from.defined.line() > 0;
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: if written {
                at(&ssh.reachable_from)
            } else {
                at(&ssh.users)
            },
            field: "ssh.reachable_from".to_owned(),
            problem: "no network named".to_owned(),
            expected: "at least one network the service answers on".to_owned(),
            found: if written {
                "an empty list"
            } else {
                "none written, so nothing reaches it"
            }
            .to_owned(),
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
        if seen.contains(&user.user.value.as_str()) {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(&user.user),
                field: "ssh.users.user".to_owned(),
                problem: "granted access twice".to_owned(),
                expected: "each account listed once".to_owned(),
                found: format!("{:?} again", user.user.value),
                remedy: "merge the two entries; if they disagree about `keys`, one of them is \
                         silently ignored"
                    .to_owned(),
            }
            .at());
        }
        seen.push(&user.user.value);
    }
    for granted in &ssh.users.value {
        if granted.keys.value.is_empty() {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(&granted.keys),
                field: "ssh.users.keys".to_owned(),
                problem: "an account let in with nothing to get in with".to_owned(),
                expected: "a public key at least, or `generate`".to_owned(),
                found: "an empty list".to_owned(),
                remedy: "write the account's public key, as its .pub file holds it, or \
                         `generate` for a pair the build makes"
                    .to_owned(),
            }
            .at());
        }
        super::once(path, &granted.keys.value, "ssh.users.keys", "key")?;
        for key in granted.declared() {
            super::users::validate_ssh_key(path, key, super::text::SSH_KEYS)?;
        }
    }
    Ok(())
}

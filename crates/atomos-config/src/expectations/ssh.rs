// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `ssh` block.
//!
//! This is the canonical case for section 23, and it is mostly negative.
//! Declaring that SSH answers on `private` says three things: that it answers
//! there, that it does **not** answer on any other declared network, and that
//! nobody outside the named accounts can log in. Only the first is visible in
//! the configuration; the other two are what an operator actually cares about.
//!
//! One more, for `keys: generate`: the private key never enters the image. That
//! claim is checked by looking, because a build that got it wrong would put the
//! same key on every machine made from this file.

use super::{Check, Expectation, Level, Origin};
use crate::schema::{Config, KeySource};

/// The port SSH answers on. Not configurable: a non-standard port is
/// obscurity, and the firewall already decides who may reach it.
const SSH_PORT: u16 = 22;

/// Reachability, access, and the absence of both where they were not declared.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(ssh) = &config.ssh else {
        // SSH is off. That is itself a claim, and the strongest one here: if
        // nothing declared it, nothing may answer on 22 from anywhere.
        return config
            .networks
            .iter()
            .map(|network| Expectation {
                id: format!("ssh:closed/{}", network.name.value),
                level: Level::Four,
                origin: Origin::defaulted("ssh"),
                check: Check::PortNotReachableFrom {
                    network: network.name.value.clone(),
                    on: network.name.value.clone(),
                    port: SSH_PORT,
                },
            })
            .collect();
    };

    let mut out = reachability(config, ssh);
    out.extend(access(config, ssh));
    out
}

/// Where SSH answers, and -- at greater length -- where it does not.
fn reachability(config: &Config, ssh: &crate::schema::Ssh) -> Vec<Expectation> {
    let mut out = Vec::new();

    for wanted in &ssh.reachable_from {
        out.push(Expectation {
            id: format!("ssh:reachable/{}", wanted.value),
            level: Level::Four,
            origin: Origin::declared("ssh.reachable_from", wanted.defined.line()),
            check: Check::PortReachableFrom {
                network: wanted.value.clone(),
                on: wanted.value.clone(),
                port: SSH_PORT,
            },
        });
    }

    // Every declared network that was *not* named. This is the half that turns
    // "reachable from private" into a statement with content.
    let unnamed = Origin::written(
        "ssh.reachable_from",
        ssh.reachable_from.first().map(|first| first.defined.line()),
    );
    for network in &config.networks {
        if ssh
            .reachable_from
            .iter()
            .any(|w| w.value == network.name.value)
        {
            continue;
        }
        out.push(Expectation {
            id: format!("ssh:unreachable/{}", network.name.value),
            level: Level::Four,
            // The list that left it out is what makes it closed.
            origin: unnamed.clone(),
            check: Check::PortNotReachableFrom {
                network: network.name.value.clone(),
                on: network.name.value.clone(),
                port: SSH_PORT,
            },
        });
    }

    out
}

/// Who may log in, who may not, and what the key material left behind.
fn access(config: &Config, ssh: &crate::schema::Ssh) -> Vec<Expectation> {
    let mut out = Vec::new();

    for granted in &ssh.users {
        let name = &granted.name.value;
        out.push(Expectation {
            id: format!("ssh:allowed/{name}"),
            level: Level::One,
            origin: Origin::declared("ssh.users.name", granted.name.defined.line()),
            check: Check::FileContains {
                path: "/etc/ssh/sshd_config.d/10-atomos.conf".to_owned(),
                needle: format!("AllowUsers {name}"),
            },
        });

        if granted.keys.value == KeySource::Generate {
            out.push(Expectation {
                id: format!("ssh:generated_key/{name}"),
                level: Level::One,
                origin: Origin::declared("ssh.users.keys", granted.keys.defined.line()),
                check: Check::FileContains {
                    path: format!("/home/{name}/.ssh/authorized_keys"),
                    needle: "ssh-ed25519 ".to_owned(),
                },
            });
        }
    }

    // Accounts that exist and were not granted access must not be able to log
    // in. Without this, adding an account quietly adds a way in.
    let left_out = Origin::written(
        "ssh.users",
        ssh.users.first().map(|first| first.name.defined.line()),
    );
    for account in &config.users {
        if ssh.users.iter().any(|u| u.name.value == account.name.value) {
            continue;
        }
        out.push(Expectation {
            id: format!("ssh:denied/{}", account.name.value),
            // sshd's own reading of its configuration for that account.
            level: Level::Two,
            origin: left_out.clone(),
            check: Check::CommandOutputExcludes {
                argv: vec![
                    "sshd".to_owned(),
                    "-T".to_owned(),
                    "-C".to_owned(),
                    format!("user={}", account.name.value),
                ],
                needle: format!("allowusers {}", account.name.value),
            },
        });
    }

    // A generated pair means a private key existed on the build machine, and the
    // claim that none of it reached the image is `hardening:no_private_keys` --
    // asked of every image rather than only of this one, because a key in an
    // image is the same fault whoever put it there.

    out
}

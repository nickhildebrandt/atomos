// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `vault` block: the machine opens its vault
//! the way the configuration says, holds it open, and has no other way to
//! fall back to (Q-115, Q-120, Q-123); and where a network's secret is the
//! vault's, NetworkManager knows the keyring that gives it (decision 0032).
//!
//! A TPM opens nothing yet -- the installer seals the key, and is not built --
//! so a configuration that says `tpm` claims nothing here, and its summary says
//! the vault is not opened at boot.

use super::{Breaker, Check, Expectation, Level, Origin, Section, dropped_in};
use crate::schema::Config;
use crate::schema::vault::{PROGRAM, RUNTIME_MOUNT, RUNTIME_SUBVOLUME};

/// The unit that opens the vault and holds it.
const KEYRING: &str = "atomos-keyring.service";

/// Why what the keyring says of itself is not broken.
const SAID_ONCE: &str = "what the keyring says once it opened the vault: stopped to break the \
                         claim, it would want the vault's passphrase again to say it, and \
                         nothing on the machine has it";

/// The vault is open, opened only the way the configuration says, and a vault
/// that does not open stops the machine.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(vault) = &config.vault else {
        return Vec::new();
    };
    let way = vault.value.unlock.value;
    if !way.opens_at_boot() {
        return Vec::new();
    }
    let origin = || Origin::declared("vault.unlock", vault.value.unlock.defined.line());
    // What systemd shows of the keyring's `property`, holding `needle`.
    let shows = |property: &str, needle: String| Check::CommandOutputContains {
        argv: vec![
            "systemctl".to_owned(),
            "show".to_owned(),
            format!("--property={property}"),
            KEYRING.to_owned(),
        ],
        needle,
    };
    let mut claims = vec![
        Expectation {
            breaker: Breaker::Unbreakable(SAID_ONCE),
            id: format!("vault:held_open/{}", way.as_str()),
            // The keyring says so once the vault opened, and not before: what
            // waits for it waits for an open vault.
            level: Level::Three,
            origin: origin(),
            check: shows("StatusText", "StatusText=The vault is open,".to_owned()),
        },
        Expectation {
            breaker: dropped_in(
                KEYRING,
                Section::Service,
                "ExecStart=\nExecStart=/bin/true broken\n",
            ),
            id: format!("vault:opened_by/{}", way.as_str()),
            level: Level::Two,
            origin: origin(),
            check: shows(
                "ExecStart",
                format!(
                    "argv[]={PROGRAM} {}{} ;",
                    way.as_str(),
                    if config.runtime_vault_pool().is_some() {
                        format!(" {RUNTIME_MOUNT}")
                    } else {
                        String::new()
                    }
                ),
            ),
        },
        Expectation {
            breaker: dropped_in(KEYRING, Section::Unit, "FailureAction=none\n"),
            // No other way to fall back to: a vault that does not open stops
            // the machine, with the reason on its console (§6a).
            id: format!("vault:not_opened_halts/{}", way.as_str()),
            level: Level::Two,
            origin: origin(),
            check: shows("FailureAction", "FailureAction=halt\n".to_owned()),
        },
    ];
    // Where a network's secret is the vault's, NetworkManager took the keyring
    // that gives it (decision 0032): the keyring says so once NetworkManager
    // accepted it, and not before.
    let secret = config
        .networks
        .iter()
        .find_map(|network| match (&network.pppoe, &network.wlan) {
            (Some(pppoe), _) => Some(("networks.pppoe.password", pppoe.password.defined.line())),
            (_, Some(wlan)) => Some(("networks.wlan.passphrase", wlan.passphrase.defined.line())),
            _ => None,
        });
    // What the machine keeps is kept on its first pool (Q-128): the keyring
    // says so once it opened the runtime vault there, and not where the pool
    // was not mounted -- and the pool's subvolume is what is mounted there.
    if let Some(pool) = config.runtime_vault_pool() {
        let origin = || Origin::declared("storage.pools", pool.name.defined.line());
        claims.push(Expectation {
            breaker: Breaker::Unbreakable(SAID_ONCE),
            id: "vault:runtime_kept".to_owned(),
            level: Level::Three,
            origin: origin(),
            check: shows("StatusText", "kept on this machine".to_owned()),
        });
        claims.push(super::mounts::answered(
            "vault:runtime_on_pool".to_owned(),
            origin(),
            RUNTIME_MOUNT,
            "LABEL",
            &pool.name.value,
        ));
        claims.push(super::mounts::answered(
            "vault:runtime_subvolume".to_owned(),
            origin(),
            RUNTIME_MOUNT,
            "FSROOT",
            &format!("/{RUNTIME_SUBVOLUME}"),
        ));
    }
    if let Some((field, line)) = secret {
        claims.push(Expectation {
            breaker: Breaker::Unbreakable(SAID_ONCE),
            id: "vault:known_to_networkmanager".to_owned(),
            level: Level::Three,
            origin: Origin::declared(field, line),
            check: shows(
                "StatusText",
                "NetworkManager asks it for its networks' secrets".to_owned(),
            ),
        });
    }
    claims
}

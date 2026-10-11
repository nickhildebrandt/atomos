// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `vault` block: the machine opens its vault
//! the way the configuration says, holds it open, and has no other way to
//! fall back to (Q-115, Q-120, Q-123); and where a network's secret is the
//! vault's, NetworkManager knows the agent that gives it (decision 0032).
//!
//! A TPM opens nothing yet -- the installer seals the key, and is not built --
//! so a configuration that says `tpm` claims nothing here, and its summary says
//! the vault is not opened at boot.

use super::{Check, Expectation, Level, Origin};
use crate::schema::Config;

/// The unit that opens the vault and holds it.
const AGENT: &str = "atomos-agent.service";

/// Where the image carries the agent.
const PROGRAM: &str = "/usr/lib/atomos/atomos-agent";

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
    let show = |property: &str| {
        vec![
            "systemctl".to_owned(),
            "show".to_owned(),
            format!("--property={property}"),
            AGENT.to_owned(),
        ]
    };
    let mut claims = vec![
        Expectation {
            id: format!("vault:held_open/{}", way.as_str()),
            // The agent says so once the vault opened, and not before: what
            // waits for it waits for an open vault.
            level: Level::Three,
            origin: origin(),
            check: Check::CommandOutputContains {
                argv: show("StatusText"),
                needle: "StatusText=The vault is open,".to_owned(),
            },
        },
        Expectation {
            id: format!("vault:opened_by/{}", way.as_str()),
            level: Level::Two,
            origin: origin(),
            check: Check::CommandOutputContains {
                argv: show("ExecStart"),
                needle: format!("argv[]={PROGRAM} {} ;", way.as_str()),
            },
        },
        Expectation {
            // No other way to fall back to: a vault that does not open stops
            // the machine, with the reason on its console (§6a).
            id: format!("vault:not_opened_halts/{}", way.as_str()),
            level: Level::Two,
            origin: origin(),
            check: Check::CommandOutputContains {
                argv: show("FailureAction"),
                needle: "FailureAction=halt\n".to_owned(),
            },
        },
    ];
    // Where a network's secret is the vault's, NetworkManager took the agent
    // that gives it (decision 0032): the agent says so once NetworkManager
    // accepted it, and not before.
    let secret = config
        .networks
        .iter()
        .find_map(|network| match (&network.pppoe, &network.wlan) {
            (Some(pppoe), _) => Some(("networks.pppoe.password", pppoe.password.defined.line())),
            (_, Some(wlan)) => Some(("networks.wlan.passphrase", wlan.passphrase.defined.line())),
            _ => None,
        });
    if let Some((field, line)) = secret {
        claims.push(Expectation {
            id: "vault:known_to_networkmanager".to_owned(),
            level: Level::Three,
            origin: Origin::declared(field, line),
            check: Check::CommandOutputContains {
                argv: show("StatusText"),
                needle: "NetworkManager asks it for its networks' secrets".to_owned(),
            },
        });
    }
    claims
}

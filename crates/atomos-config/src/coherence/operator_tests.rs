// SPDX-License-Identifier: Apache-2.0

//! The operator's tests against the rest of the file (Q-186): a test asked
//! from outside names networks the file declares, and ones the prober can
//! stand on -- a wire's, and not a `WireGuard` network of its own, which it
//! joins only as a device; and an answer asked to be authenticated of a
//! resolver that checks none.

use atomos_yaml::Spanned;

use super::Anchor;
use crate::error::{Contradiction, Error};
use crate::schema::{Config, at as location};

/// Every check about the tests.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    for test in &config.tests {
        let named = [
            ("tests.from", test.from.as_ref()),
            ("tests.network", test.network.as_ref()),
            ("tests.route", test.route.as_ref()),
            ("tests.ping", test.ping.as_ref()),
            ("tests.ntp", test.ntp.as_ref()),
        ];
        for (field, network) in named {
            if let Some(network) = network {
                on_a_wire(path, config, field, network)?;
            }
        }
        authenticated_where_checked(path, config, test)?;
    }
    Ok(())
}

/// A name asked to be answered authenticated, of the machine's resolver:
/// one that checks no signature -- `dns.dnssec: false` -- marks no answer
/// so, and the test could never hold.
fn authenticated_where_checked(
    path: &str,
    config: &Config,
    test: &crate::schema::operator_tests::Test,
) -> Result<(), Error> {
    let (Some(asked), Some(unchecked)) = (
        test.authenticated.as_ref().filter(|asked| asked.value),
        config
            .dns
            .as_ref()
            .and_then(|dns| dns.value.dnssec.as_ref())
            .filter(|dnssec| !dnssec.value),
    ) else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the test {:?} asks for an answer the resolver authenticated, and this machine's \
             resolver checks no signature",
            test.name.value
        ),
        primary: Anchor {
            location: location(asked),
            field: "tests.authenticated".to_owned(),
            note: "asks for an authenticated answer".to_owned(),
        },
        related: vec![Anchor {
            location: location(unchecked),
            field: "dns.dnssec".to_owned(),
            note: "passes answers on unchecked, and marks none authenticated".to_owned(),
        }],
        remedy:
            "take `authenticated: true` out of the test, or let the resolver check the signatures: \
                 `dns.dnssec` is true by default"
                .to_owned(),
    }
    .at())
}

/// A network a test names: declared, and carried by a wire.
fn on_a_wire(
    path: &str,
    config: &Config,
    field: &str,
    network: &Spanned<String>,
) -> Result<(), Error> {
    let declared = config
        .networks
        .iter()
        .find(|declared| declared.name.value == network.value);
    let (problem, remedy) = match declared {
        Some(declared) if !config.is_tunnel(declared) => return Ok(()),
        Some(_) => (
            format!(
                "a test is asked on {:?}, a WireGuard network of its own, which no wire carries",
                network.value
            ),
            "the prober stands on the machine's wires; a device of the tunnel's is asked as \
             `wireguard:joined`, from the internet"
                .to_owned(),
        ),
        None => {
            let known: Vec<&str> = config
                .networks
                .iter()
                .map(|declared| declared.name.value.as_str())
                .collect();
            (
                format!(
                    "a test is asked on a network called {:?}, which is not declared",
                    network.value
                ),
                if known.is_empty() {
                    "no networks are declared at all; add one under `networks`".to_owned()
                } else {
                    format!("the declared networks are: {}", known.join(", "))
                },
            )
        }
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem,
        primary: Anchor {
            location: location(network),
            field: field.to_owned(),
            note: format!("names {:?}", network.value),
        },
        related: Vec::new(),
        remedy,
    }
    .at())
}

// SPDX-License-Identifier: Apache-2.0

//! `dns`'s threat protection against the rest of the project (decision
//! 0089): an allowance names networks this machine serves.

use super::{Anchor, Contradiction, Error, location};
use crate::schema::Config;
use crate::schema::networks::Role;

/// Check the block against the rest of the file.
///
/// # Errors
///
/// Returns the first [`Error::Contradiction`] found.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    let Some(dns) = &config.dns else {
        return Ok(());
    };
    for allowance in &dns.value.allowances {
        for network in &allowance.networks {
            let served = config.networks.iter().any(|served| {
                served.role.value == Role::Provider && served.name.value == network.value
            });
            if !served {
                return Err(Contradiction {
                    path: path.to_owned(),
                    problem: format!(
                        "{} is let through for {}, a network this machine does not serve",
                        allowance.name.value, network.value
                    ),
                    primary: anchor(location(network), "dns.allowances.networks", "named here"),
                    related: Vec::new(),
                    remedy: "an allowance is for the clients of a network whose resolver this \
                             machine is: name one it serves (`role: provider`)"
                        .to_owned(),
                }
                .at());
            }
        }
    }
    Ok(())
}

fn anchor(location: crate::error::Location, field: &str, note: &str) -> Anchor {
    Anchor {
        file: None,
        location,
        field: field.to_owned(),
        note: note.to_owned(),
    }
}

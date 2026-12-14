// SPDX-License-Identifier: Apache-2.0

//! `dns`'s threat protection against the rest of the project (decision
//! 0089): an allowance names networks this machine serves and groups its
//! firewall declares, and abuse.ch's key is given only where the project's
//! `use` allows the feeds it fetches.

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
        for group in &allowance.client_groups {
            if !config
                .firewall
                .client_groups
                .iter()
                .any(|declared| declared.name.value == group.value)
            {
                return Err(Contradiction {
                    path: path.to_owned(),
                    problem: format!(
                        "{} is let through for the group {}, which the firewall does not \
                         declare",
                        allowance.name.value, group.value
                    ),
                    primary: anchor(
                        location(group),
                        "dns.allowances.client_groups",
                        "named here",
                    ),
                    related: Vec::new(),
                    remedy: "declare the group under `firewall.client_groups`, with its clients' \
                             addresses, or name a network"
                        .to_owned(),
                }
                .at());
            }
        }
    }
    if let Some(key) = &dns.value.feeds_key
        && config.usage() == atomos_threats::feed::Use::Commercial
    {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: "abuse.ch's key fetches URLhaus and ThreatFox, whose terms allow \
                      not-for-profit use, or a company's under Spamhaus's licence, and the \
                      project's use is commercial"
                .to_owned(),
            primary: anchor(location(key), "dns.feeds_key", "given here"),
            related: config
                .usage
                .iter()
                .map(|usage| anchor(location(usage), "use", "said here"))
                .collect(),
            remedy: "where the project is not commercial -- a home, a club, a charity -- write \
                     `use: not_for_profit` in atomos.project.yaml, and where a company holds \
                     Spamhaus's licence of abuse.ch's data, `use: licensed`; otherwise leave \
                     the key out, and Feodo Tracker, free for any use, is fetched alone"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

fn anchor(location: crate::error::Location, field: &str, note: &str) -> Anchor {
    Anchor {
        location,
        field: field.to_owned(),
        note: note.to_owned(),
    }
}

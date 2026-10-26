// SPDX-License-Identifier: Apache-2.0

//! What a machine that runs a network answers there of the project's other
//! machines (round 15, the project's derivation): each one's name, and each
//! of its sites, as the address it has there.
//!
//! Asked by the prober from the network, as a client there asks. A machine
//! that takes its address by DHCP is answered by its lease, which only a
//! test world with that machine in it has; its names are asked there.

use super::tests::answered_otherwise;
use super::{Check, Expectation, Level, NameFrom, Origin};
use crate::schema::{Config, Role};

pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for network in config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
    {
        let on = &network.name.value;
        for neighbour in &network.neighbours {
            let Some(address) = neighbour.address() else {
                continue;
            };
            let mut names = vec![(neighbour.name.clone(), None)];
            if let Some(domain) = &config.domain {
                names.push((format!("{}.{}", neighbour.name, domain.value), None));
                names.extend(
                    neighbour
                        .sites
                        .iter()
                        .map(|site| (format!("{site}.{}", domain.value), Some(site.as_str()))),
                );
            }
            for (name, site) in names {
                // Derived from the project's entry of the machine: a line of
                // the project file.
                let mut origin = Origin::declared("machines.name", neighbour.entered.line);
                origin.in_project = true;
                out.push(Expectation {
                    id: match site {
                        Some(site) => format!("networks:answers/{on}/{}/{site}", neighbour.name),
                        None => format!("networks:answers/{on}/{name}"),
                    },
                    level: Level::Four,
                    origin,
                    check: Check::Resolves(NameFrom {
                        network: on.clone(),
                        on: on.clone(),
                        name: name.clone(),
                        address: Some(address.to_owned()),
                        dnssec: false,
                        answered: true,
                    }),
                    breaker: answered_otherwise(&name, Some(address), false),
                });
            }
        }
    }
    out
}

// SPDX-License-Identifier: Apache-2.0

//! `networks` — what this machine is on each network.
//!
//! [§5b]'s small face, and today only half of it. A network has two halves:
//! what is served *on* it, which is this module's business, and which socket
//! it *is*, which comes from outside the configuration and is
//! [Q-034](../../../docs/QUESTIONS.md). The first half needs no device, so it
//! is built; the second waits for the installer.
//!
//! What is built: a network this machine **provides** is served — DHCP with a
//! pool, a router, a resolver and a clock, and its subdomain answered
//! authoritatively. A network it merely **joins** gets nothing, and that is
//! the claim worth making: a DHCP server on somebody else's uplink breaks
//! their network and is invisible from ours.
//!
//! [§5b]: ../../../CONTRIBUTING.md

use atomos_config::Config;
use atomos_config::schema::Role;
use atomos_modulekit::{Build, Error, Module, Step};

use crate::dnsmasq::{self, Served};

/// The name the configuration and the build log use.
pub const ID: &str = "networks";

/// The module.
#[derive(Debug)]
pub struct Networks;

impl Module for Networks {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u32 {
        1
    }

    fn after(&self) -> &'static [&'static str] {
        &[dnsmasq::ID]
    }

    fn steps(&self, config: &Config) -> Result<Vec<Step>, Error> {
        Ok(config
            .networks
            .iter()
            .filter(|network| network.role.value == Role::Provider)
            .map(|network| {
                // One step per served network, so that adding a second one
                // does not redo the first.
                let mut step = Step::new(ID, format!("serve the {} network", network.name.value))
                    .with("network", &network.name.value)
                    .with("address", &network.address.value);

                if let Some(dhcp) = &network.dhcp {
                    step = step.with("pool", &dhcp.range.value);
                }
                // The subdomain is a name under the instance's domain, and it
                // is one name: neither half means anything alone.
                if let (Some(subdomain), Some(domain)) = (&network.subdomain, &config.domain) {
                    step = step.with("domain", format!("{}.{}", subdomain.value, domain.value));
                }
                step
            })
            .collect())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let missing = |what: &str| Error::Unsupported {
            module: ID,
            problem: format!("a step with no {what} in it, which the planner does not produce"),
        };
        let network = step
            .inputs
            .get("network")
            .ok_or_else(|| missing("network"))?;
        let address = step
            .inputs
            .get("address")
            .ok_or_else(|| missing("address"))?;

        dnsmasq::serve(
            build,
            &Served {
                network: network.clone(),
                // The address the configuration gave, without its prefix
                // length: what a client is told is where to send packets, not
                // how large the network is.
                address: address.split('/').next().unwrap_or(address).to_owned(),
                pool: step.inputs.get("pool").and_then(|range| {
                    let (first, last) = range.split_once('-')?;
                    Some((first.to_owned(), last.to_owned()))
                }),
                domain: step.inputs.get("domain").cloned(),
            },
        )
    }
}

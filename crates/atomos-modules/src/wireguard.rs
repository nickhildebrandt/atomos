// SPDX-License-Identifier: Apache-2.0

//! `wireguard` — the devices that may join a network from anywhere
//! (Q-017, Q-132).
//!
//! An access joins a network; it never creates one. What makes a network of
//! the VPN's own a tunnel is NetworkManager's profile for it, which the
//! profiles' maker writes beside every other network's — with its private key
//! left to the vault's agent, which answers NetworkManager with it, so that no
//! file on the machine holds it (decision 0032). Its port is opened on the
//! public network by the firewall, which counts the flows a peer starts.
//!
//! What this module adds is what the access needs of the machine itself:
//!
//! - **`wg`**, from `wireguard-tools`, which shows what the kernel holds — the
//!   port, the key, each peer and when it last shook hands — and which the
//!   claims ask with.
//! - **Loose reverse-path filtering on each tunnel's interface** (master prompt
//!   §27): every other interface keeps the hardening's strict mode, and what a
//!   tunnel carries beside an ordinary network is routed asymmetrically by its
//!   nature. Written for the interface by name, so that systemd applies it as
//!   the interface appears.

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_config::schema::at;
use atomos_modulekit::{Build, Error, Generated, Module, Place, Step};

use crate::apt::{self, Request};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "wireguard";

/// What shows the kernel's `WireGuard` state.
const TOOLS: &str = "wireguard-tools";

/// Where the loose filtering is written: beside the hardening's own, read
/// after it is applied to every interface that exists and again for each one
/// that appears.
const SYSCTL: &str = "/etc/sysctl.d/70-atomos-wireguard.conf";

/// The module.
#[derive(Debug)]
pub struct WireGuard;

impl Module for WireGuard {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID, apt::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(first) = config.wireguard.first() else {
            return Ok(Vec::new());
        };
        let tunnels: Vec<&str> = config
            .networks
            .iter()
            .filter(|network| config.is_tunnel(network))
            .map(|network| network.name.value.as_str())
            .collect();
        Ok(vec![
            apt::installing(
                Step::new(
                    ID,
                    format!("Configure WireGuard: {}", accesses(config).join(", ")),
                ),
                [TOOLS],
            )
            .declared("wireguard", at(&first.network))
            .writes(Place::path(SYSCTL))
            .with("tunnels", tunnels.join(" ")),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let tunnels = step
            .inputs
            .get("tunnels")
            .ok_or_else(|| Error::Unsupported {
                module: ID,
                problem:
                    "a step with no tunnels in it -- not even none of them, which is what the \
                      planner produces for accesses that all join a network with a wire"
                        .to_owned(),
            })?;
        apt::install(
            build,
            &Request {
                packages: vec![TOOLS.to_owned()],
            },
        )?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: SYSCTL.to_owned(),
                contents: loose(tunnels.split_whitespace()),
                because: "what a tunnel carries is routed asymmetrically (master prompt §27)"
                    .to_owned(),
            },
        )
    }
}

/// Each access as the build log says it: the network it joins, and its port.
fn accesses(config: &Config) -> Vec<String> {
    config
        .wireguard
        .iter()
        .map(|access| {
            format!(
                "{} on port {}",
                access.network.value,
                access.port_or_default()
            )
        })
        .collect()
}

/// The sysctl drop-in: loose reverse-path filtering on each tunnel's
/// interface, and the reason beside it.
fn loose<'a>(tunnels: impl Iterator<Item = &'a str>) -> String {
    let mut out = String::from(
        "# Written by atomos: what a WireGuard tunnel carries beside an ordinary\n\
         # network is routed asymmetrically, so its interface filters by reverse\n\
         # path loosely (2); every other interface keeps the strict mode.\n",
    );
    for tunnel in tunnels {
        let _ = writeln!(out, "net.ipv4.conf.{tunnel}.rp_filter = 2");
    }
    out
}

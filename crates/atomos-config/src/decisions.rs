// SPDX-License-Identifier: Apache-2.0

//! What a configuration decides without saying so.
//!
//! Much of what a machine is follows from its configuration without being
//! written in it: a machine that serves a network asks its own resolver and
//! forwards packets; an installation remembers its first boot and a network-
//! booted machine does not. Deriving these is right — a field for each would be
//! a field for contradicting the rest of the file — and a derivation nobody sees
//! is the silent behaviour §6a forbids. So **every derived, implicit decision is
//! printed when a machine is built**, and this is the one function both
//! commands print from: a decision that is not here is not derived here.
//!
//! Each one says what was decided and what it was decided from, in the words a
//! person reading a build log would want.

use crate::schema::{Config, Role, Target};

/// One decision the configuration implies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// What was decided about: `resolver`, `forwarding`, `first boot`.
    pub about: &'static str,
    /// The answer.
    pub decided: String,
    /// What it follows from, as a reader would want to check it.
    pub because: String,
}

/// Every decision this configuration implies, in a settled order.
#[must_use]
pub fn derive(config: &Config) -> Vec<Decision> {
    let mut out = Vec::new();
    out.extend(resolver_and_forwarding(config));
    out.push(first_boot(config));
    out.extend(wireless_country(config));
    out
}

/// Which country a wireless card is told it is in, when there is one (Q-067).
fn wireless_country(config: &Config) -> Option<Decision> {
    let wifi = config
        .drivers
        .iter()
        .any(|driver| driver.value == crate::schema::Driver::Wifi);
    if !wifi {
        return None;
    }
    let country = crate::country::of(config);
    Some(Decision {
        about: "wireless country",
        decided: country.code,
        because: country.because,
    })
}

/// The two that follow from whether this machine runs a network of its own.
///
/// A machine that serves a network runs the resolver for it, so it asks itself;
/// one that only joins networks takes what they hand out. The same fact decides
/// forwarding: a machine that serves a network is a router, and one that only
/// joins is not (§12).
fn resolver_and_forwarding(config: &Config) -> Vec<Decision> {
    let served: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
        .map(|network| network.name.value.as_str())
        .collect();

    if served.is_empty() {
        let because = if config.networks.is_empty() {
            "it is on no network of its own making".to_owned()
        } else {
            "it only joins networks: every one of them is `role: consumer`".to_owned()
        };
        return vec![
            Decision {
                about: "resolver",
                decided: "whatever the network hands out".to_owned(),
                because: because.clone(),
            },
            Decision {
                about: "forwarding",
                decided: "off".to_owned(),
                because,
            },
        ];
    }

    let because = format!("it serves {}", served.join(", "));
    vec![
        Decision {
            about: "resolver",
            decided: "this machine, on the loopback".to_owned(),
            because: because.clone(),
        },
        Decision {
            about: "forwarding",
            decided: "on".to_owned(),
            because,
        },
    ]
}

/// Whether first-boot work is remembered or repeats.
fn first_boot(config: &Config) -> Decision {
    match config.target_or_default() {
        Target::Installation => Decision {
            about: "first boot",
            decided: "remembered".to_owned(),
            because: if config.target.is_some() {
                "`target: installation` has a disk to remember it on".to_owned()
            } else {
                "an installation, which is the default target, has a disk to remember it on"
                    .to_owned()
            },
        },
        Target::NetworkBoot => Decision {
            about: "first boot",
            decided: "every boot".to_owned(),
            because: "`target: network_boot` has nowhere to remember it".to_owned(),
        },
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What a configuration decides without saying so.
//!
//! Much of what a machine is follows from its configuration without being
//! written in it: a machine that serves a network asks its own resolver and
//! forwards packets; a machine with a pool remembers its first boot and one
//! without is stateless. Deriving these is right — a field for each would be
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
    out.extend(stateless(config));
    out.push(first_boot(config));
    out.push(journal(config));
    out.extend(output(config));
    out.extend(wireless_country(config));
    out.extend(replaced_by_a_copy(config));
    out
}

/// The files atomos writes that a copy replaces, as the configuration says
/// (Q-099). Written down rather than derived -- but one of atomos's own files
/// is not what atomos made it, and that is said every time, where every other
/// thing a build decides is said.
fn replaced_by_a_copy(config: &Config) -> impl Iterator<Item = Decision> + '_ {
    config
        .files
        .iter()
        .filter(|file| file.replaces_atomos())
        .map(|file| Decision {
            about: "replaced",
            decided: format!("{} by {}", file.to.value, file.from.value),
            because: format!(
                "`replaces_atomos` says so at line {}, and atomos would write it otherwise",
                file.replaces_atomos
                    .as_ref()
                    .map_or(file.to.defined.line(), |replaces| replaces.defined.line())
            ),
        })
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

/// That an image is stateless, said only of one that is (Q-114): atomos
/// decides it from the configuration, and a machine nothing outlives a boot on
/// is one whose operator should know it -- and whose installer's checks of the
/// hardware it is bound to do not run, because nothing installs it.
fn stateless(config: &Config) -> Option<Decision> {
    // What is mounted is somebody else's filesystem, and outlives a boot: the
    // machine keeps nothing of its own, which is not the same as nothing.
    let kept = if config.mounts.is_empty() {
        "nothing written while it runs outlives a boot"
    } else {
        "nothing written while it runs outlives a boot but what goes onto its mounts"
    };
    (!config.is_persistent()).then(|| Decision {
        about: "persistence",
        decided: "none: a stateless image".to_owned(),
        because: format!(
            "no pool is declared, so {kept}, no installer is needed, and the checks an \
             installer makes of the hardware do not run"
        ),
    })
}

/// Whether first-boot work is remembered or repeats.
fn first_boot(config: &Config) -> Decision {
    let target = config.target_or_default();
    let named = if config.target.is_some() {
        format!("`target: {}`", target.as_str())
    } else {
        "an installation, which is the default target,".to_owned()
    };
    let remembered = config.remembers_its_first_boot();
    let because = match (target, remembered) {
        (Target::Vm, true) => {
            format!("{named} has a data partition to remember it on")
        }
        (Target::Vm, false) => {
            format!("{named} has no pool, so its disk has nowhere to remember it")
        }
        (_, true) => format!("{named} has a pool to remember it on"),
        (_, false) => format!("{named} has no pool to remember it on"),
    };
    Decision {
        about: "first boot",
        decided: if remembered {
            "remembered"
        } else {
            "every boot"
        }
        .to_owned(),
        because,
    }
}

/// Where the journal is kept, for how long and how much of it (Q-136).
fn journal(config: &Config) -> Decision {
    let written = config.journal.as_ref().map(|journal| &journal.value);
    let days = config.journal_keeps();
    let how_long = if written.is_some_and(|journal| journal.keep.is_some()) {
        format!("the {days} days are what `journal.keep` says")
    } else {
        format!("the {days} days are atomos's own, as `journal.keep` is not written")
    };
    match config.journal_pool() {
        Some(pool) => Decision {
            about: "journal",
            decided: format!(
                "kept on the pool {}, {days} days, {}",
                pool.name.value,
                written
                    .and_then(|journal| journal.size.as_ref())
                    .map_or_else(
                        || "a tenth of the pool at most".to_owned(),
                        |size| format!("at most {}", size.value)
                    )
            ),
            because: format!(
                "it is the first pool, and the journal has a subvolume of its own there; \
                 {how_long}"
            ),
        },
        None => Decision {
            about: "journal",
            decided: format!("in memory, at most 64 MiB, {days} days"),
            because: format!("no pool is declared, so it is lost at every boot; {how_long}"),
        },
    }
}

/// What a build produces, when the configuration does not say.
fn output(config: &Config) -> Option<Decision> {
    if !config.output.is_empty() {
        return None;
    }
    let made: Vec<&str> = config.artefacts().iter().map(|a| a.as_str()).collect();
    Some(Decision {
        about: "output",
        decided: made.join(", "),
        because: format!(
            "`output` is not written, and a {} is booted from that",
            match config.target_or_default() {
                Target::Vm => "virtual machine",
                Target::Installation | Target::NetworkBoot => "machine",
            }
        ),
    })
}

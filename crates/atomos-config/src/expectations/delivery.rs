// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from `target` and `output`.
//!
//! `target` is observable in the running system, because it decides whether
//! first-boot work is remembered. `output` is not: the running system cannot
//! see which files came out of the build that made it, so those claims are
//! checked offline against what the build wrote.

use super::{Check, Expectation, Level, Origin};
use crate::schema::{Config, Target, artefacts};

/// One claim per artefact, plus two for the first-boot behaviour.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();

    for artefact in artefacts(&config.output) {
        out.push(Expectation {
            id: format!("output:built/{}", artefact.as_str()),
            level: Level::Two,
            origin: if config.output.is_empty() {
                Origin::defaulted("output")
            } else {
                Origin::declared(
                    "output",
                    config
                        .output
                        .iter()
                        .find(|a| a.value == artefact)
                        .map_or(0, |a| a.defined.line()),
                )
            },
            check: Check::ArtefactExists {
                kind: artefact.as_str().to_owned(),
            },
        });
    }

    let target = config.target_or_default();
    let origin = config.target.as_ref().map_or_else(
        || Origin::defaulted("target"),
        |t| Origin::declared("target", t.defined.line()),
    );

    out.push(Expectation {
        id: "target:recorded".to_owned(),
        level: Level::One,
        origin: origin.clone(),
        check: Check::FileEquals {
            path: "/etc/atomos/target".to_owned(),
            content: match target {
                Target::Installation => "installation".to_owned(),
                Target::NetworkBoot => "network_boot".to_owned(),
            },
        },
    });

    // The half that matters: whether first-boot work is remembered. An
    // installation that re-runs it on every boot would regenerate the machine
    // id and the SSH host keys each time, which looks like a network fault
    // rather than a configuration one.
    out.push(Expectation {
        id: "target:first_boot_runs_once".to_owned(),
        level: Level::Three,
        origin,
        check: match target {
            Target::Installation => Check::CommandOutputContains {
                argv: first_boot_condition(),
                needle: "ConditionPathExists".to_owned(),
            },
            Target::NetworkBoot => Check::CommandOutputExcludes {
                argv: first_boot_condition(),
                needle: "ConditionPathExists".to_owned(),
            },
        },
    });

    out
}

fn first_boot_condition() -> Vec<String> {
    vec![
        "systemctl".to_owned(),
        "show".to_owned(),
        "atomos-first-boot.service".to_owned(),
        "-p".to_owned(),
        "ConditionPathExists".to_owned(),
    ]
}

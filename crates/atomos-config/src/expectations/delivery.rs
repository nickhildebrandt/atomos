// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from `target` and `output`.
//!
//! `target` is observable in the running system, because it decides whether
//! first-boot work is remembered. `output` is not: the running system cannot
//! see which files came out of the build that made it, so those claims are
//! checked offline against what the build wrote.

use super::{Check, Expectation, Level, Origin};
use crate::schema::{Artefact, Config, Target};

/// One claim per artefact, plus two for the first-boot behaviour.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();

    // What was written, each from its own line; or what the target makes
    // when nothing was.
    let asked: Vec<(Artefact, Origin)> = if config.output.is_empty() {
        config
            .artefacts()
            .into_iter()
            .map(|artefact| (artefact, Origin::defaulted("output")))
            .collect()
    } else {
        config
            .output
            .iter()
            .map(|written| {
                (
                    written.value,
                    Origin::declared("output", written.defined.line()),
                )
            })
            .collect()
    };
    for (artefact, origin) in asked {
        out.push(Expectation {
            id: format!("output:built/{}", artefact.as_str()),
            level: Level::One,
            origin,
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
            content: target.as_str().to_owned(),
        },
    });

    // The half that matters: whether first-boot work is remembered. An
    // installation that re-runs it on every boot would regenerate the machine
    // id and the SSH host keys each time, which looks like a network fault
    // rather than a configuration one.
    out.push(Expectation {
        id: "target:first_boot_runs_once".to_owned(),
        // What systemd loaded for the unit, which is the manager's report.
        level: Level::Two,
        origin: origin.clone(),
        check: if config.remembers_its_first_boot() {
            Check::CommandOutputContains {
                argv: first_boot_condition(),
                needle: "ConditionPathExists=".to_owned(),
            }
        } else {
            Check::CommandOutputExcludes {
                argv: first_boot_condition(),
                needle: "ConditionPathExists=".to_owned(),
            }
        },
    });

    // A virtual machine's console is where a pipeline reads it: the serial
    // line. Asked of the kernel's own command line on the running machine,
    // because that is what the kernel was actually started with.
    if target == Target::Vm {
        out.push(Expectation {
            id: "target:vm/serial_console".to_owned(),
            level: Level::Two,
            origin,
            check: Check::FileContains {
                path: "/proc/cmdline".to_owned(),
                needle: "console=ttyS0".to_owned(),
            },
        });
        out.extend(partitions(config));
    }

    out
}

/// Each pool's partition, at the size the image gave it, as the running kernel
/// sees it on its `virtio` disk (Q-070).
///
/// The first partition is the ESP, so a pool is the partition after it, in the
/// order `storage` declares the pools. The kernel counts in 512-byte sectors
/// whatever the disk's own block size, which is why the claim is in sectors.
fn partitions(config: &Config) -> Vec<Expectation> {
    let Some(vm) = &config.vm else {
        return Vec::new();
    };
    config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .enumerate()
        .filter_map(|(index, pool)| {
            let size = vm.value.pools.get(&pool.name.value)?;
            let bytes = crate::schema::vm::size_of(&size.value)?;
            let number = index + 2;
            Some(Expectation {
                id: format!("target:vm/partition/{}", pool.name.value),
                level: Level::Two,
                origin: Origin::declared("vm.pools", size.defined.line()),
                check: Check::FileEquals {
                    path: format!("/sys/block/vda/vda{number}/size"),
                    content: (bytes / 512).to_string(),
                },
            })
        })
        .collect()
}

/// The unit as systemd loaded it, drop-ins included. Not `systemctl show -p
/// ConditionPathExists`: conditions are not properties it prints, and that
/// answered nothing either way.
fn first_boot_condition() -> Vec<String> {
    vec![
        "systemctl".to_owned(),
        "cat".to_owned(),
        "atomos-first-boot.service".to_owned(),
    ]
}

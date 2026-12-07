// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from `target` and `outputs`.
//!
//! `target` is observable in the running system: the image records it, and a
//! virtual machine's console and disk are what the target made them. `outputs`
//! is not: the running system cannot see which files came out of the build
//! that made it, so those claims are checked offline against what the build
//! wrote. Whether first-boot work is remembered is not the target's but the
//! pools' (Q-114), and claimed with the storage.

use super::{Breaker, Check, Expectation, Level, Origin, Why};
use crate::schema::{Artefact, Config, Target};

/// One claim per artefact, the recorded target, and a virtual machine's
/// console and partitions.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();

    // What was written, each from its own line; or what the target makes
    // when nothing was.
    let asked: Vec<(Artefact, Origin)> = if config.outputs.is_empty() {
        config
            .artefacts()
            .into_iter()
            .map(|artefact| (artefact, Origin::defaulted("outputs")))
            .collect()
    } else {
        config
            .outputs
            .iter()
            .map(|written| {
                (
                    written.value,
                    Origin::declared("outputs", written.defined.line()),
                )
            })
            .collect()
    };
    for (artefact, origin) in asked {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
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
        breaker: Breaker::OfItsKind,
        id: "target:recorded".to_owned(),
        level: Level::One,
        origin: origin.clone(),
        check: Check::FileEquals {
            path: "/etc/atomos/target".to_owned(),
            content: target.as_str().to_owned(),
        },
    });

    // A virtual machine's console is where a pipeline reads it: the serial
    // line. Asked of the kernel's own command line on the running machine,
    // because that is what the kernel was actually started with.
    if target == Target::Vm {
        out.push(Expectation {
            breaker: Breaker::Unbreakable(
                Why::SetAtStart,
                "the command line the kernel was started with, which nothing changes while it \
                 runs",
            ),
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
            let size = vm.value.size(&pool.name.value)?;
            let bytes = size.value.bytes();
            let number = index + 2;
            Some(Expectation {
                breaker: Breaker::Unbreakable(
                    Why::Data,
                    "the partition its pool is on: made smaller to break the claim, it would \
                     take the pool's data with it",
                ),
                id: format!("target:vm/partition/{}", pool.name.value),
                level: Level::Two,
                origin: Origin::declared("vm.pools.size", size.defined.line()),
                check: Check::FileEquals {
                    path: format!("/sys/block/vda/vda{number}/size"),
                    content: (bytes / 512).to_string(),
                },
            })
        })
        .collect()
}

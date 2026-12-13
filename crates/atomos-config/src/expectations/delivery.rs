// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from `target` and `outputs`.
//!
//! `target` is observable in the running system: the image records it, and a
//! virtual machine's console and disk are what the target made them. `outputs`
//! is not: the running system cannot see which files came out of the build
//! that made it, so those claims are checked offline against what the build
//! wrote. Whether first-boot work is remembered is not the target's but the
//! pools' (Q-114), and claimed with the storage.
//!
//! A machine the target puts on a disk reads its system from its slot,
//! through dm-verity (decision 0061): that the root is read so, that the
//! root hash it is held to is the signed command line's, that the parity
//! is in use, and that the slot is the one the command line names, each
//! asked of the kernel and the disk on the running machine ([`root`]). A
//! machine booted over the network carries its system in its UKI (Q-404),
//! and claims none of it.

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
            id: format!("output:built/{}", artefact.word()),
            level: Level::One,
            origin,
            check: Check::ArtefactExists {
                kind: artefact.word().to_owned(),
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
            content: target.word().to_owned(),
        },
    });

    if target != Target::NetworkBoot {
        out.extend(root(&origin));
    }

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

/// What every claim of the root's reads the signed command line with, in
/// `bash`: `word <prefix>`, the value of the first word that starts with it,
/// and `option <name>`, one of `systemd.verity_root_options=`.
pub(super) const THE_COMMAND_LINE: &str = "line=$(cat /proc/cmdline); \
     word() { for w in $line; do case $w in \"$1\"*) printf '%s' \"${w#\"$1\"}\"; \
     return 0;; esac; done; return 1; }; \
     option() { word systemd.verity_root_options= | tr , '\\n' | sed -n \"s/^$1=//p\"; }; \
     data=$(word systemd.verity_root_data=PARTUUID=); \
     hash=$(word systemd.verity_root_hash=PARTUUID=); \
     device=; for block in /sys/block/dm-*; do \
     [ \"$(cat \"$block/dm/name\" 2>/dev/null)\" = root ] && device=${block##*/}; done; ";

/// The command line, bound over by a copy of itself with `word`'s value
/// changed to `to`, and back (Q-230): the kernel's own line is never
/// touched, and what reads it reads the copy for the moment.
fn the_command_line_saying(word: &str, to: &str) -> Breaker {
    Breaker::Commands {
        breaks: format!(
            "sed 's/{word}[^ ]*/{word}{to}/' /proc/cmdline > /run/atomos-broken-cmdline && \
             mount --bind /run/atomos-broken-cmdline /proc/cmdline"
        ),
        mends: "umount /proc/cmdline && rm /run/atomos-broken-cmdline".to_owned(),
    }
}

/// A claim of the root's, its `script` run by `bash` after
/// [`THE_COMMAND_LINE`].
fn of_the_root(id: &str, breaker: Breaker, origin: &Origin, script: &str) -> Expectation {
    Expectation {
        breaker,
        id: format!("target:root/{id}"),
        level: Level::Two,
        origin: origin.clone(),
        check: Check::CommandSucceeds {
            argv: vec![
                "bash".to_owned(),
                "-c".to_owned(),
                format!("{THE_COMMAND_LINE}{script}"),
            ],
        },
    }
}

/// The system read from its slot through dm-verity (decision 0061), asked of
/// the kernel and the disk.
///
/// - `verified`: a live device-mapper device named `root`, and the squashfs
///   on it the one `/` shows -- mounted a second time, read-only, its
///   `os-release` the same bytes.
/// - `hash`: the root hash on the signed command line is that of the tree on
///   the verity partition it names -- the salt and the top block, as format 1
///   hashes them. Every block the kernel reads is held to the root hash it
///   was given, so a root that reads is one held to this hash.
/// - `parity`: the parity is in use -- the command line names it on the
///   verity partition, at two roots, and the kernel keeps the buffers
///   dm-verity makes only for a table with forward error correction.
/// - `slot`: the device stands on exactly the two partitions the command
///   line names, which the firmware's UKI carried: the slot it booted is
///   the one its entry names.
fn root(origin: &Origin) -> Vec<Expectation> {
    vec![
        of_the_root(
            "verified",
            Breaker::Unbreakable(
                Why::SetAtStart,
                "the device the root is read from, made before the root was entered: taken \
                 away, the machine would lose its root",
            ),
            origin,
            "[ -n \"$device\" ] && [ \"$(cat /sys/block/$device/dm/suspended)\" = 0 ] && \
             seen=$(mktemp -d) && mount -o ro -t squashfs /dev/$device \"$seen\" && \
             { cmp -s \"$seen/usr/lib/os-release\" /usr/lib/os-release; same=$?; \
             umount \"$seen\"; rmdir \"$seen\"; exit $same; }",
        ),
        of_the_root(
            "hash",
            the_command_line_saying("roothash=", &"0".repeat(64)),
            origin,
            "root=$(word roothash=) && salt=$(option salt) && \
             offset=$(option hash-offset) && size=$(option hash-block-size) && \
             top=$({ printf '%b' \"$(printf '%s' \"$salt\" | sed 's/../\\\\x&/g')\"; \
             dd if=/dev/disk/by-partuuid/$hash bs=$size skip=$((offset / size)) count=1 \
             status=none; } | sha256sum) && [ -n \"$root\" ] && [ \"${top%% *}\" = \"$root\" ]",
        ),
        of_the_root(
            "parity",
            Breaker::Unbreakable(
                Why::SetAtStart,
                "the table dm-verity was loaded with as the machine started, which nothing \
                 changes under the root mounted from it",
            ),
            origin,
            "[ \"$(option fec-device)\" = \"PARTUUID=$hash\" ] && \
             [ \"$(option fec-roots)\" = 2 ] && [ -e /sys/kernel/slab/dm_verity_fec_buffers ]",
        ),
        of_the_root(
            "slot",
            the_command_line_saying(
                "systemd.verity_root_data=PARTUUID=",
                "00000000-0000-0000-0000-000000000000",
            ),
            origin,
            "[ -n \"$device\" ] && \
             have=$(ls /sys/block/$device/slaves | sort | tr '\\n' ' ') && \
             want=$(for uuid in $data $hash; do \
             basename \"$(readlink -f /dev/disk/by-partuuid/$uuid)\"; done | sort | tr '\\n' ' ') && \
             [ -n \"$have\" ] && [ \"$have\" = \"$want\" ]",
        ),
    ]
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

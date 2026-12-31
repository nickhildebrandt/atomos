// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from `target`.
//!
//! `target` is observable in the running system: the image records it, and a
//! virtual machine's console and disk are what the target made them. What the
//! build wrote is not: the running system cannot see which files came out of
//! the build that made it, so that claim is checked offline against what the
//! build wrote -- its UKI, of every target alike (decision 0141). Whether first-boot work is remembered is not the target's but the
//! pools' (Q-114), and claimed with the storage.
//!
//! Every machine reads its system from its slot, through dm-verity
//! (decisions 0061 and 0063): that the root is read so, that the root hash it
//! is held to is the signed command line's, that the parity is in use, and
//! that the slot is the one the command line names, each asked of the kernel
//! and the disk on the running machine ([`root`]).

use super::{Breaker, Check, Expectation, Level, Origin, Outcome, Scripted, Why};
use crate::schema::storage::member;
use crate::schema::{Config, Target};

/// The UKI built, the recorded target, and a virtual machine's console and
/// partitions.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    let target = config.target.value;
    let origin = Origin::placed("target", &config.target);

    // What every build writes, whatever the target: the UKI.
    out.push(Expectation {
        breaker: Breaker::OfItsKind,
        id: "output:built/uki".to_owned(),
        level: Level::One,
        origin: origin.clone(),
        check: Check::ArtefactExists {
            kind: "uki".to_owned(),
        },
    });

    // The boot set the image declares its installation lays out (Q-508;
    // roadmap M19.30): its level's count of disks, `boot <n>`, in the file
    // atomos Setup's install program holds the settings' `boot` to -- the
    // standard's two where the file writes nothing, a virtual machine's
    // one.
    out.push(Expectation {
        breaker: Breaker::OfItsKind,
        id: "target:boot_set".to_owned(),
        level: Level::Two,
        origin: Origin::written(
            "boot.disks",
            config
                .boot
                .as_ref()
                .map(|boot| crate::schema::at(&boot.value.disks)),
        ),
        check: Check::FileContains {
            path: atomos_hardware::requirements::DECLARED.to_owned(),
            needle: format!("\nboot {}\n", config.boot_level().disks()),
        },
    });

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

    out.extend(root(&origin));

    // A virtual machine's console is where a pipeline reads it: the serial
    // line. Asked of the kernel's own command line on the running machine,
    // because that is what the kernel was actually started with -- in a
    // test, the image's own words, which the test's line keeps whole, the
    // harness reading this same line (archreview-r9 item 3). Broken by the line
    // bound over with its first serial console another, as every claim of
    // the line is.
    if target == Target::Vm {
        out.push(Expectation {
            breaker: the_command_line_saying("console=ttyS", "9"),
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
/// and `option <name>`, one of `systemd.verity_root_options=`; `device`, the
/// device-mapper's device `root`; and `data` and `hash`, the partitions
/// beneath it by the kernel's names, the system's first, as they lie.
pub(super) const THE_COMMAND_LINE: &str = "line=$(cat /proc/cmdline); \
     word() { for w in $line; do case $w in \"$1\"*) printf '%s' \"${w#\"$1\"}\"; \
     return 0;; esac; done; return 1; }; \
     option() { word systemd.verity_root_options= | tr , '\\n' | sed -n \"s/^$1=//p\"; }; \
     device=; for block in /sys/block/dm-*; do \
     [ \"$(cat \"$block/dm/name\" 2>/dev/null)\" = root ] && device=${block##*/}; done; \
     data=; hash=; [ -n \"$device\" ] && for beneath in $(for p in /sys/block/$device/slaves/*; \
     do printf '%s %s\\n' \"$(cat \"$p/partition\")\" \"${p##*/}\"; done | sort -n | cut -d' ' -f2); \
     do if [ -z \"$data\" ]; then data=$beneath; else hash=$beneath; fi; done; ";

/// The command line, bound over by a copy of itself with `word`'s value
/// changed to `to`, and back (Q-230): the kernel's own line is never
/// touched, and what reads it reads the copy for the moment. Its claim, a
/// script that reads the line, meets another answer: the value changed.
pub(super) fn the_command_line_saying(word: &str, to: &str) -> Breaker {
    Breaker::Commands {
        breaks: format!(
            "sed 's/{word}[^ ]*/{word}{to}/' /proc/cmdline > /run/atomos-broken-cmdline && \
             mount --bind /run/atomos-broken-cmdline /proc/cmdline"
        ),
        mends: "umount /proc/cmdline && rm /run/atomos-broken-cmdline".to_owned(),
        outcome: Outcome::Otherwise,
    }
}

/// A claim of the root's, its `script` run by `bash` after
/// [`THE_COMMAND_LINE`].
fn of_the_root(id: &str, breaker: Breaker, origin: &Origin, script: &str) -> Expectation {
    let (id, argv) = Scripted::TargetRoot.claim(
        id,
        vec![
            "bash".to_owned(),
            "-c".to_owned(),
            format!("{THE_COMMAND_LINE}{script}"),
        ],
    );
    Expectation {
        breaker,
        id,
        level: Level::Two,
        origin: origin.clone(),
        check: Check::CommandSucceeds { argv },
    }
}

/// The system read from its slot through dm-verity (decision 0061), asked of
/// the kernel and the disk.
///
/// - `verified`: a live device-mapper device named `root`, and the squashfs
///   on it the one `/` shows -- mounted a second time, read-only, its
///   `os-release` the same bytes.
/// - `hash`: the root hash on the signed command line is that of the tree on
///   the verity partition the device stands on -- the salt and the top
///   block, as format 1 hashes them, and as `atomos-init` found the slot
///   by. Every block the kernel reads is held to the root hash it was
///   given, so a root that reads is one held to this hash.
/// - `parity`: the parity is in use -- the command line places it, at two
///   roots, and the kernel keeps the buffers dm-verity makes only for a
///   table with forward error correction.
/// - `slot`: the device stands on one slot's two partitions, by the names
///   they were laid out with -- `atomos-a` and `atomos-a-verity`, or B's --
///   which no update changes (decision 0067).
/// - `hash_driver`: dm-verity hashes with the best implementation of the
///   command line's hash the processor runs -- the driver the kernel said it
///   took when the table was loaded, which it keeps while the root is
///   mounted, is the one of the highest priority among those the kernel has
///   now (`/proc/crypto`) of its synchronous message-digest interface
///   (`shash`), self-tested and not internal: SHA-NI's where the processor
///   has it. Not an asynchronous one (`ahash`), an offload engine's, which
///   the running system loads later and which is no instruction of the
///   processor's (roadmap M15.87).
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
             dd if=/dev/$hash bs=$size skip=$((offset / size)) count=1 \
             status=none; } | sha256sum) && [ -n \"$hash\" ] && [ -n \"$root\" ] && \
             [ \"${top%% *}\" = \"$root\" ]",
        ),
        of_the_root(
            "parity",
            Breaker::Unbreakable(
                Why::SetAtStart,
                "the table dm-verity was loaded with as the machine started, which nothing \
                 changes under the root mounted from it",
            ),
            origin,
            "[ -n \"$(option fec-offset)\" ] && \
             [ \"$(option fec-roots)\" = 2 ] && [ -e /sys/kernel/slab/dm_verity_fec_buffers ]",
        ),
        of_the_root(
            "slot",
            Breaker::Commands {
                breaks: format!(
                    "{THE_COMMAND_LINE}sed 's/^PARTNAME=.*/PARTNAME=other/' \
                     /sys/class/block/$data/uevent > /run/atomos-broken-uevent && \
                     printf %s \"$data\" > /run/atomos-broken-at && \
                     mount --bind /run/atomos-broken-uevent /sys/class/block/$data/uevent"
                ),
                mends: "umount \"/sys/class/block/$(cat /run/atomos-broken-at)/uevent\" && \
                        rm /run/atomos-broken-uevent /run/atomos-broken-at"
                    .to_owned(),
                outcome: Outcome::Otherwise,
            },
            origin,
            "[ -n \"$data\" ] && [ -n \"$hash\" ] && \
             [ \"$(ls /sys/block/$device/slaves | wc -l)\" = 2 ] && \
             name=$(sed -n 's/^PARTNAME=//p' /sys/class/block/$data/uevent) && \
             case \"$name\" in atomos-a|atomos-b) ;; *) false;; esac && \
             grep -qx \"PARTNAME=$name-verity\" /sys/class/block/$hash/uevent",
        ),
        of_the_root(
            "hash_driver",
            Breaker::Commands {
                breaks: format!(
                    "{THE_COMMAND_LINE}algorithm=$(option hash) && {{ cat /proc/crypto; \
                     printf 'name         : %s\\ndriver       : %s-broken\\n\
                     priority     : 10000\\nselftest     : passed\\ninternal     : no\\n\
                     type         : shash\\n\\n' \"$algorithm\" \"$algorithm\"; }} \
                     > /run/atomos-broken-crypto && \
                     mount --bind /run/atomos-broken-crypto /proc/crypto"
                ),
                mends: "umount /proc/crypto && rm /run/atomos-broken-crypto".to_owned(),
                outcome: Outcome::Otherwise,
            },
            origin,
            &format!(
                "algorithm=$(option hash) && [ -n \"$algorithm\" ] && \
                 said=$({read}) && \
                 taken=$(printf '%s\\n' \"$said\" | sed -n \
                 \"s/^device-mapper: verity: $algorithm using [as]hash \\\"\\(.*\\)\\\"$/\\1/p\" | \
                 head -n 1) && \
                 best=$(awk -v algorithm=\"$algorithm\" 'BEGIN {{ RS = \"\"; FS = \"\\n\" }} \
                 {{ delete field; for (i = 1; i <= NF; i++) {{ split($i, pair, / *: /); \
                 field[pair[1]] = pair[2] }} if (field[\"name\"] == algorithm && \
                 field[\"type\"] == \"shash\" && field[\"selftest\"] == \"passed\" && \
                 field[\"internal\"] == \"no\" && field[\"priority\"] + 0 > top) \
                 {{ top = field[\"priority\"] + 0; best = field[\"driver\"] }} }} \
                 END {{ print best }}' /proc/crypto) && \
                 [ -n \"$taken\" ] && [ \"$taken\" = \"$best\" ]",
                read = super::reading::read(
                    "--dmesg --boot --output=cat '--grep=^device-mapper: verity: '"
                ),
            ),
        ),
    ]
}

/// Each pool's partition, at the size the image gave it, as the running kernel
/// sees it (Q-070), on whichever disk it is -- `virtio`'s or SCSI's, the
/// first or another.
///
/// Found by the name the build gave it -- the first member of its pool,
/// [`member`], beside the type that marks it as one (Q-370) -- never by its
/// number in the table: the ESP and the two slots come first (decision
/// 0061), and a number counted from the layout moves whenever the layout
/// does. The kernel counts in 512-byte sectors whatever the disk's own block
/// size, which is why the claim is in sectors.
fn partitions(config: &Config) -> Vec<Expectation> {
    config
        .pools
        .iter()
        .filter_map(|pool| {
            let size = pool.capacity.as_ref()?;
            let sectors = size.value.bytes() / 512;
            let name = super::quoted(&format!("PARTNAME={}", member(&pool.name.value, 1)));
            // The one partition of that name, among every block device the
            // kernel has, as it says it -- each a line of its own, so that
            // `data:1` is not `data:10`, and a partition, never a disk -- and
            // its size; none of that name fails.
            let (id, argv) = Scripted::TargetVmPartition.claim(
                &pool.name.value,
                vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "for partition in {BLOCK}/*; do \
                         grep -qx DEVTYPE=partition \"$partition/uevent\" || continue; \
                         grep -qx {name} \"$partition/uevent\" || continue; \
                         [ \"$(cat \"$partition/size\")\" = {sectors} ]; exit; done; exit 1"
                    ),
                ],
            );
            Some(Expectation {
                breaker: Breaker::Unbreakable(
                    Why::Data,
                    "the partition its pool is on: made smaller to break the claim, it would \
                     take the pool's data with it",
                ),
                id,
                level: Level::Two,
                origin: Origin::placed("pools.capacity", size),
                check: Check::CommandSucceeds { argv },
            })
        })
        .collect()
}

/// Where the kernel describes every block device it has, each disk and each
/// partition of one, a directory each.
const BLOCK: &str = "/sys/class/block";

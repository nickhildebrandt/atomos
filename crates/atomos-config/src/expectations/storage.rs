// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `storage` block, on ZFS ([decision 0054]).
//!
//! The interesting claim is the one `mirrored` makes, and it has two
//! halves. On: the pool's data must be on a mirror, because that is what
//! makes a checksum error repairable. Off: it must **not** be -- a pool that
//! quietly ended up mirrored when the file said it would not be is a surprise
//! about where the capacity went.
//!
//! Encryption is the same shape. Declaring it produces a claim that every
//! dataset atomos mounts from the pool is encrypted with `aes-256-gcm`, its
//! key loaded and written nowhere; not declaring it produces the claim that
//! none is, so that "we thought this pool was encrypted" is a question a
//! test can answer.
//!
//! And what a machine with a pool is beside its pools: its host ID, which
//! every pool it imports carries, of its machine ID; the ARC held to its
//! share of the memory; and `zed`, which says in the journal what the pools
//! went through.
//!
//! [decision 0054]: ../../../../docs/decisions/0054-zfs-the-one-filesystem.md

use super::{
    Breaker, Check, Expectation, Level, Origin, Section, Why, answers, covered, dropped_in, quoted,
    started,
};
use crate::schema::Config;
use crate::schema::storage::{ENCRYPTION, Mounted, Pool, dataset, key_unit};

/// Why a pool's being imported is not broken: everything mounted from it is
/// mounted from what is imported.
const IMPORTED: &str = "the pool imported, which every dataset mounted from it stands on: \
                        exported to break the claim, each would be unmounted from under the \
                        services that keep their state there";

/// Why a pool's error counters are not broken.
const COUNTED: &str = "the count of the errors each of the pool's devices met, which nothing short \
                       of a failing device raises";

/// What `zed` says in the journal as it starts: ZFS's event daemon, its
/// version after it.
const ZED_STARTED: &str = "ZFS Event Daemon";

/// Per pool: imported, its disks, its integrity, its encryption, its key
/// written nowhere where it has one, and eight of its health; per dataset it
/// declares, two -- each where it is mounted; and once, its host ID, its
/// ARC and `zed`.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(storage) = &config.storage else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let datasets = config.datasets();
    for pool in &storage.pools {
        let own: Vec<(String, bool)> = datasets
            .iter()
            .filter(|one| std::ptr::eq(one.pool, pool))
            .map(|one| (one.zfs_name(), one.encrypted))
            .collect();
        out.extend(pool_claims(pool, &own));
        out.extend(health_claims(pool));
    }
    out.extend(storage.mounted().iter().flat_map(dataset_claims));
    if let Some(first) = storage.pools.first() {
        out.extend(machine_claims(config, first));
    }
    out
}

/// Whether the pool keeps its data mirrored or not, as asked: whether a
/// mirror is among its devices.
fn integrity(pool: &Pool) -> Expectation {
    let name = &pool.name.value;
    // Integrity, from whichever side was asked for.
    let origin = if pool.mirrored.defined.line() > 0 {
        Origin::declared("storage.pools.mirrored", pool.mirrored.defined.line())
    } else {
        Origin::defaulted("storage.pools.mirrored")
    };
    // A mirror's line in the pool's layout, `mirror-0`, whole at the start
    // of its line: not "anything but one disk", which a stripe of two --
    // each block once -- would have passed.
    let mirrors = format!(
        "zpool list -H -v -o name {} | grep -q '^[[:space:]]*mirror-[0-9]*$'",
        quoted(name)
    );
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::Data,
            "how the pool keeps its data, mirrored or not: a disk detached to break the claim, \
             the mirror would be resilvered whole when it came back",
        ),
        id: format!("storage:integrity/{name}"),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                if pool.mirrored.value {
                    mirrors
                } else {
                    format!("! {mirrors}")
                },
            ],
        },
    }
}

/// A pool's own claims: imported, its disks, its integrity and, where atomos
/// mounts a dataset of it, its encryption -- in `datasets`, as ZFS names
/// them, each with whether it is encrypted.
fn pool_claims(pool: &Pool, datasets: &[(String, bool)]) -> Vec<Expectation> {
    let name = &pool.name.value;
    let origin = Origin::declared("storage.pools.name", pool.name.defined.line());

    let mut out = vec![
        Expectation {
            breaker: Breaker::Unbreakable(Why::StoodOn, IMPORTED),
            id: format!("storage:imported/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: answers(&format!("zpool list -H -o name {}", quoted(name)), name),
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Data,
                "how many disks the pool spans: one taken out of it to break the claim, the pool \
                 would be resilvered when it came back",
            ),
            id: format!("storage:disks/{name}"),
            level: Level::Three,
            origin: Origin::declared("storage.pools.disks", pool.disks.defined.line()),
            // At least as many as declared: the number is what the pool
            // needs, and an installer may give it more. Each disk is a line
            // of the pool's layout naming its device by its path; read as a
            // number, so that 1 is not found in 10.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "test \"$(zpool list -H -v -P -o name {} | grep -c '^[[:space:]]*/dev/')\" \
                         -ge {}",
                        quoted(name),
                        pool.disks.value
                    ),
                ],
            },
        },
        integrity(pool),
    ];
    if datasets.is_empty() {
        return out;
    }
    let origin_of_encryption = Origin::written(
        "storage.pools.encrypted",
        pool.encrypted
            .as_ref()
            .map(|written| written.defined.line()),
    );
    let listed = |encrypted: bool| {
        datasets
            .iter()
            .filter(|(_, is)| *is == encrypted)
            .map(|(dataset, _)| quoted(dataset))
            .collect::<Vec<_>>()
            .join(" ")
    };
    // Every dataset atomos mounts from the pool, each asked about itself:
    // the cipher, and -- where there is one -- that its key is loaded and
    // is a key, not a passphrase. A list of none is a loop that runs none.
    let encrypted = format!(
        "for dataset in {}; do \
         [ \"$(zfs get -H -o value encryption,keystatus,keyformat \"$dataset\" | tr '\\n' ' ')\" \
         = '{ENCRYPTION} available raw ' ] || exit 1; done; \
         for dataset in {}; do \
         [ \"$(zfs get -H -o value encryption \"$dataset\")\" = off ] || exit 1; done",
        listed(true),
        listed(false)
    );
    out.push(Expectation {
        breaker: Breaker::Unbreakable(
            Why::Data,
            "whether the pool's datasets are encrypted, which only writing each again changes",
        ),
        id: format!("storage:encrypted/{name}"),
        level: Level::Three,
        origin: origin_of_encryption.clone(),
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), encrypted],
        },
    });
    if let Some((first, _)) = datasets.iter().find(|(_, encrypted)| *encrypted) {
        let first = quoted(first);
        let unit = key_unit(name);
        out.push(Expectation {
            // Its place written down as a file, for a moment, and taken back:
            // nothing is written there, and the key stays loaded.
            breaker: Breaker::Commands {
                breaks: format!("zfs set keylocation=file:///run/atomos-broken.key {first}"),
                mends: format!("zfs set keylocation=prompt {first}"),
            },
            id: format!("storage:key_not_on_disk/{name}"),
            level: Level::Three,
            origin: origin_of_encryption,
            // Its key is in no file ZFS reads, and the unit that loaded it
            // holds it no more: systemd takes a oneshot's credentials away
            // as it ends.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "for dataset in {}; do \
                         [ \"$(zfs get -H -o value keylocation \"$dataset\")\" = prompt ] || exit 1; \
                         done; [ ! -e {} ]",
                        listed(true),
                        quoted(&format!("/run/credentials/{unit}"))
                    ),
                ],
            },
        });
    }
    out
}

/// A pool looked after: its scrub's, its trim's, its error counters' and
/// its room's timers running, and each run once, under its own confinement,
/// to its end -- the scrub over the whole pool, the trim over every device
/// that takes a discard, the check finding every device healthy and the
/// room under nine tenths.
fn health_claims(pool: &Pool) -> Vec<Expectation> {
    let name = &pool.name.value;
    let origin = Origin::declared("storage.pools.name", pool.name.defined.line());
    let mut out = Vec::new();
    for (what, every, runs, broken) in [
        (
            "scrub",
            "scrubbed_monthly",
            "scrubs",
            Some("a scrub that cannot run, as one its confinement stopped would"),
        ),
        (
            "trim",
            "trimmed_weekly",
            "trims",
            Some("a trim that cannot run, as one its confinement stopped would"),
        ),
        ("device-errors", "errors_watched", "device_errors", None),
        ("pool-room", "room_watched", "room", None),
    ] {
        out.push(Expectation {
            breaker: timer_stopped(name, what),
            id: format!("storage:{every}/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: timer_active(name, what),
        });
        out.push(Expectation {
            breaker: match (what, broken) {
                (_, Some(_)) => dropped_in(
                    &format!("atomos-{what}-{name}.service"),
                    Section::Service,
                    "ExecStart=\nExecStart=/bin/false",
                ),
                ("device-errors", None) => Breaker::Unbreakable(Why::Hardware, COUNTED),
                (_, None) => Breaker::Unbreakable(
                    Why::Data,
                    "how full the pool is, which only writing to it changes: filled to break \
                     the claim, everything on it would be refused its next write",
                ),
            },
            id: format!("storage:{runs}/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: service_runs(name, what),
        });
    }
    out
}

/// A dataset the configuration declares, where it is mounted: ZFS, and the
/// dataset it names.
fn dataset_claims(one: &Mounted<'_>) -> Vec<Expectation> {
    let (subvolume, mount) = (one.subvolume, &one.path);
    vec![
        Expectation {
            breaker: covered(mount),
            id: format!("storage:mounted{mount}"),
            level: Level::Three,
            // Where the configuration says where it goes: its own mount.
            origin: Origin::declared("storage.pools.subvolumes.path", one.said.line),
            // What is mounted there last, which is what everything that
            // looks there sees: another filesystem laid over the pool hides it.
            check: answers(&visible(mount, "FSTYPE"), "zfs"),
        },
        Expectation {
            breaker: covered(mount),
            id: format!("storage:dataset{mount}"),
            level: Level::Three,
            origin: Origin::declared(
                "storage.pools.subvolumes.name",
                subvolume.name.defined.line(),
            ),
            // The dataset's whole name: `data/www` is not `data/www_old`.
            check: answers(
                &visible(mount, "SOURCE"),
                &dataset(&one.pool.name.value, &subvolume.name.value),
            ),
        },
    ]
}

/// What `findmnt` says of the filesystem mounted at `mount` last -- the one
/// that is seen there -- as a command `sh` runs.
fn visible(mount: &str, field: &str) -> String {
    format!(
        "findmnt --noheadings --output {field} --mountpoint {} | tail -n 1",
        quoted(mount)
    )
}

/// What a machine with a pool is beside its pools, claimed once, from its
/// first pool's line: its host ID, its ARC, and `zed` saying what the pools
/// went through.
fn machine_claims(config: &Config, first: &Pool) -> Vec<Expectation> {
    let origin = Origin::declared("storage.pools.name", first.name.defined.line());
    let share = config.arc_share();
    let arc = "/sys/module/zfs/parameters/zfs_arc_max";
    let wanted = format!(
        "$(( $(sed -n 's/^MemTotal: *\\([0-9]*\\) kB$/\\1/p' /proc/meminfo) * 1024 * {share} / 100 ))"
    );
    vec![
        Expectation {
            // Another host ID in the file, for a moment: what a pool is
            // imported under next, which no import does while it is broken.
            breaker: Breaker::Commands {
                breaks:
                    "cp /etc/hostid /run/atomos-hostid.kept && printf '\\001\\000\\000\\000' > \
                         /etc/hostid"
                        .to_owned(),
                mends: "cp /run/atomos-hostid.kept /etc/hostid && rm /run/atomos-hostid.kept"
                    .to_owned(),
            },
            id: "storage:hostid".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            // The last of the machine ID's four groups of eight digits that
            // is not all noughts, as `atomos-init` takes it, and what the C
            // library reads -- and OpenZFS, the same four bytes.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "id=$(cat /etc/machine-id) && for at in 25 17 9 1; do \
                     group=$(printf %s \"$id\" | cut -c \"$at-$((at + 7))\"); \
                     [ \"$group\" = 00000000 ] || break; done; [ \"$(hostid)\" = \"$group\" ]"
                        .to_owned(),
                ],
            },
        },
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("echo 0 > {arc}"),
                mends: format!("echo {wanted} > {arc}"),
            },
            id: "storage:arc".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            // What the module was loaded with: the share of what the kernel
            // says the machine has, worked out as the load worked it out.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!("test \"$(cat {arc})\" = \"{wanted}\""),
                ],
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Said,
                "zed said so as it started, in this boot's journal",
            ),
            id: "storage:zed_said".to_owned(),
            level: Level::Three,
            origin,
            // In the journal under its own name, as it says everything: what
            // it starts with, its version after it.
            check: Check::CommandOutputContains {
                argv: ["journalctl", "--boot", "--output=cat", "--identifier=zed"]
                    .map(str::to_owned)
                    .to_vec(),
                needle: ZED_STARTED.to_owned(),
            },
        },
    ]
}

/// A pool's timer of atomos's, `atomos-<what>-<pool>.timer`, active.
fn timer_active(name: &str, what: &str) -> Check {
    Check::CommandSucceeds {
        argv: vec![
            "systemctl".to_owned(),
            "is-active".to_owned(),
            "--quiet".to_owned(),
            format!("atomos-{what}-{name}.timer"),
        ],
    }
}

/// A pool's service of atomos's started, and run to its end -- where the
/// pool is imported at all: without it the start would fail at once, at
/// every question of a daemon that asks again until the machine settles, for
/// an answer that is no then as now.
fn service_runs(name: &str, what: &str) -> Check {
    Check::CommandSucceeds {
        argv: vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "zpool list -H -o name {} >/dev/null 2>&1 && systemctl start {}",
                quoted(name),
                quoted(&format!("atomos-{what}-{name}.service"))
            ),
        ],
    }
}

/// A pool's timer stopped, and started again.
fn timer_stopped(name: &str, what: &str) -> Breaker {
    let timer = quoted(&format!("atomos-{what}-{name}.timer"));
    Breaker::Commands {
        breaks: format!("systemctl stop {timer}"),
        mends: started(&timer),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_pool_nothing_is_mounted_from_claims_no_encryption() {
        // Read without the check step, which refuses such a pool: its
        // encryption is asked of the datasets atomos mounts, and there are
        // none.
        let config: crate::schema::Config = serde_saphyr::from_str(
            "name: gw\nstorage:\n  pools:\n    - name: data\n      disks: 2\n      \
             subvolumes: []\n    - name: more\n      disks: 1\n      mirrored: false\n      \
             subvolumes: []\n",
        )
        .expect("read");
        let ids: Vec<String> = super::derive(&config)
            .into_iter()
            .map(|expectation| expectation.id)
            .collect();
        assert!(
            ids.iter().any(|id| id == "storage:imported/more"),
            "{ids:?}"
        );
        assert!(ids.iter().any(|id| id == "storage:scrubs/more"), "{ids:?}");
        assert!(
            !ids.iter().any(|id| id == "storage:encrypted/more"),
            "{ids:?}"
        );
        // The first pool keeps the journal, which is a dataset atomos mounts.
        assert!(
            ids.iter().any(|id| id == "storage:encrypted/data"),
            "{ids:?}"
        );
    }
}

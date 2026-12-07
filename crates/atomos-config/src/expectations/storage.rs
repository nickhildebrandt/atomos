// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `storage` block.
//!
//! The interesting claim is the one `enforce_integrity` makes, and it has two
//! halves. On: the data profile must be a mirrored one, because that is what
//! makes a checksum error repairable. Off: it must **not** be — a pool that
//! quietly ended up mirrored when the file said it would not be is a surprise
//! about where the capacity went.
//!
//! Encryption is the same shape. Declaring it produces a claim that the
//! devices are LUKS; not declaring it produces the claim that they are not, so
//! that "we thought this pool was encrypted" is a question a test can answer.

use super::{
    Breaker, Check, Expectation, Level, Origin, Section, Why, answers, covered, dropped_in, quoted,
    started,
};
use crate::schema::{Config, Mounted, Pool};

/// Why a pool's label is not broken: what is mounted from its disks is
/// mounted by it, and systemd takes a mount away with its device.
const LABELLED: &str = "the label the pool's disks carry, which what is mounted from them is \
                        mounted by: changed to break the claim, systemd would unmount it";

/// Why a pool's error counters are not broken.
const COUNTED: &str = "the kernel's count of the errors each of the pool's devices met, which \
                       nothing short of a failing device raises";

/// Four claims per pool and nine of its health, plus two per subvolume -- each where it is mounted,
/// by its own `mount` or by the service that keeps its state on it.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(storage) = &config.storage else {
        return Vec::new();
    };
    let mounted = storage.mounted(&config.apps);
    let mut out = Vec::new();
    for pool in &storage.pools {
        let first = mounted.iter().find(|one| std::ptr::eq(one.pool, pool));
        out.extend(pool_claims(pool, first.map(|one| one.path.as_str())));
        if let Some(first) = first {
            out.extend(health_claims(pool));
            out.extend(room_claims(pool, &first.path));
        }
    }
    out.extend(mounted.iter().flat_map(subvolume_claims));
    out
}

/// Whether the pool keeps its data mirrored or not, as asked: from its first
/// mounted subvolume, where it has one.
fn integrity(pool: &Pool, first: Option<&str>) -> Option<Expectation> {
    let name = &pool.name.value;
    // Integrity, from whichever side was asked for. A mirrored profile reports
    // as RAID1 or RAID10; an unmirrored one as single or DUP.
    let integrity_origin = if pool.enforce_integrity.defined.line() > 0 {
        Origin::declared(
            "storage.pools.enforce_integrity",
            pool.enforce_integrity.defined.line(),
        )
    } else {
        Origin::defaulted("storage.pools.enforce_integrity")
    };
    // `btrfs filesystem df` needs a mount point rather than a label, so the
    // pool's first mounted subvolume stands in for the pool -- and the check
    // step refuses a pool with none, which would have no mount point to ask.
    first.map(|first| {
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Data,
                "how the pool keeps its data, mirrored or not: converted to break the claim, \
                 every block would be written again",
            ),
            id: format!("storage:integrity/{name}"),
            level: Level::Three,
            origin: integrity_origin,
            // Mirrored, asked for as such: `RAID1` is also the start of RAID10
            // and RAID1C3, all of them mirrored. Not "anything but single",
            // which a DUP profile -- two copies on one disk -- would have
            // passed.
            check: Check::CommandOutputContains {
                argv: ["btrfs", "filesystem", "df", first]
                    .map(str::to_owned)
                    .to_vec(),
                needle: if pool.enforce_integrity.value {
                    "Data, RAID1"
                } else {
                    "Data, single"
                }
                .to_owned(),
            },
        }
    })
}

fn pool_claims(pool: &Pool, first: Option<&str>) -> Vec<Expectation> {
    let name = &pool.name.value;
    let origin = Origin::declared("storage.pools.name", pool.name.defined.line());

    let mut out = vec![
        Expectation {
            breaker: Breaker::Unbreakable(Why::StoodOn, LABELLED),
            id: format!("storage:exists/{name}"),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: vec![
                    "blkid".to_owned(),
                    "-t".to_owned(),
                    format!("LABEL={name}"),
                    "-o".to_owned(),
                    "device".to_owned(),
                ],
                needle: "/dev/".to_owned(),
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Data,
                "how many disks the pool spans: one taken out of it to break the claim, the pool \
                 would be rewritten without it",
            ),
            id: format!("storage:disks/{name}"),
            level: Level::Three,
            origin: Origin::declared("storage.pools.disks", pool.disks.defined.line()),
            // At least as many as declared: the number is what the pool
            // needs, and an installer may give it more. Read as a number, so
            // that 1 is not found in 10.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "test \"$(btrfs filesystem show {} | sed -n 's/.*Total devices \\([0-9]*\\) FS.*/\\1/p')\" -ge {}",
                        quoted(name),
                        pool.disks.value
                    ),
                ],
            },
        },
    ];

    out.extend(integrity(pool, first));

    out.push(Expectation {
        breaker: Breaker::Unbreakable(
            Why::Data,
            "whether the pool's disks are encrypted, which only making the pool again changes",
        ),
        id: format!("storage:encrypted/{name}"),
        level: Level::Three,
        origin: Origin::written(
            "storage.pools.encrypted",
            pool.encrypted
                .as_ref()
                .map(|written| written.defined.line()),
        ),
        // Every device that carries the pool's label, each asked about
        // itself -- and none found is a failure: with nothing to name,
        // `lsblk` lists every device there is, and another one's answer
        // would have been this one's.
        check: {
            let is = if pool.is_encrypted() { "=" } else { "!=" };
            Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "devices=$(blkid -t LABEL={name} -o device) && [ -n \"$devices\" ] && \
                         for device in $devices; do \
                         [ \"$(lsblk -dno TYPE \"$device\")\" {is} crypt ] || exit 1; done"
                    ),
                ],
            }
        },
    });

    out
}

/// A pool looked after (V5): its scrub's, its balance's and its error
/// counters' timers running, and each run once, under its own confinement, to
/// its end -- the scrub over the whole pool, the balance over its emptiest
/// chunks, the check finding every counter nought.
fn health_claims(pool: &Pool) -> Vec<Expectation> {
    let name = &pool.name.value;
    let origin = Origin::declared("storage.pools.name", pool.name.defined.line());
    let active = |what: &str| timer_active(name, what);
    let runs = |what: &str| service_runs(name, what);
    let stopped = |what: &str| timer_stopped(name, what);
    vec![
        Expectation {
            breaker: stopped("scrub"),
            id: format!("storage:scrubbed_monthly/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: active("scrub"),
        },
        Expectation {
            // A scrub that cannot run, as one its confinement stopped would.
            breaker: dropped_in(
                &format!("atomos-scrub-{name}.service"),
                Section::Service,
                "ExecStart=\nExecStart=/bin/false",
            ),
            id: format!("storage:scrubs/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: runs("scrub"),
        },
        Expectation {
            breaker: stopped("balance"),
            id: format!("storage:balanced_monthly/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: active("balance"),
        },
        Expectation {
            // A balance that cannot run, as one its confinement stopped would.
            breaker: dropped_in(
                &format!("atomos-balance-{name}.service"),
                Section::Service,
                "ExecStart=\nExecStart=/bin/false",
            ),
            id: format!("storage:balances/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: runs("balance"),
        },
        Expectation {
            breaker: stopped("device-errors"),
            id: format!("storage:errors_watched/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: active("device-errors"),
        },
        Expectation {
            breaker: Breaker::Unbreakable(Why::Hardware, COUNTED),
            id: format!("storage:device_errors/{name}"),
            level: Level::Three,
            origin,
            check: runs("device-errors"),
        },
    ]
}

fn subvolume_claims(one: &Mounted<'_>) -> Vec<Expectation> {
    let (subvolume, mount) = (one.subvolume, &one.path);
    vec![
        Expectation {
            breaker: covered(mount),
            id: format!("storage:mounted{mount}"),
            level: Level::Three,
            // Where the configuration says where it goes: its own mount, or
            // the service that keeps its state on it.
            origin: if one.field == "apps.subvolume" {
                Origin::declared("apps.subvolume", one.said.line)
            } else {
                Origin::declared("storage.pools.subvolumes.mount", one.said.line)
            },
            // What is mounted there last, which is what everything that
            // looks there sees: another filesystem laid over the pool hides it.
            check: answers(&visible(mount, "FSTYPE"), "btrfs"),
        },
        Expectation {
            breaker: covered(mount),
            id: format!("storage:subvol{mount}"),
            level: Level::Three,
            origin: Origin::declared(
                "storage.pools.subvolumes.name",
                subvolume.name.defined.line(),
            ),
            // One option of the list, whole: `subvol=/www` is a part of
            // `subvol=/www_old`.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "{} | tr , '\\n' | grep -qx {}",
                        visible(mount, "OPTIONS"),
                        quoted(&format!("subvol=/{}", subvolume.name.value))
                    ),
                ],
            },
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

/// A pool's trim and its room: the round 15 test that trim is active, and how
/// full it is, checked every day and claimed under nine tenths (Q-296).
fn room_claims(pool: &Pool, first: &str) -> Vec<Expectation> {
    let name = &pool.name.value;
    let origin = Origin::declared("storage.pools.name", pool.name.defined.line());
    let active = |what: &str| timer_active(name, what);
    let runs = |what: &str| service_runs(name, what);
    let stopped = |what: &str| timer_stopped(name, what);
    vec![
        Expectation {
            // Trim off for the pool, and on again as btrfs turns it on: the
            // filesystem's own, so every mount of the pool has it or not.
            breaker: Breaker::Commands {
                breaks: format!("mount {} -o remount,nodiscard", quoted(first)),
                mends: format!("mount {} -o remount,discard=async", quoted(first)),
            },
            id: format!("storage:trimmed/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            // Every device of the pool that takes a discard -- an SSD, or a
            // virtual disk that passes it on -- has the pool trimmed:
            // `discard` among the mount's options, which btrfs sets itself
            // on such a disk. One that takes none has nothing to trim; and
            // no device at all is a pool that is not there, as for its
            // encryption, not one trimmed.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "disks=$(blkid -t LABEL={} -o device) && [ -n \"$disks\" ] || \
                         {{ echo 'no device carries the pool'; exit 1; }}; for disk in $disks; do \
                         [ \"$(lsblk -dno DISC-MAX \"$disk\" | tr -d ' ')\" != 0B ] || continue; \
                         findmnt -no OPTIONS {} | tr , '\\n' | grep -q '^discard' || \
                         {{ echo \"$disk takes a discard and the pool is not trimmed\"; exit 1; }}; done",
                        quoted(name),
                        quoted(first)
                    ),
                ],
            },
        },
        Expectation {
            breaker: stopped("pool-room"),
            id: format!("storage:room_watched/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: active("pool-room"),
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Data,
                "how full the pool is, which only writing to it changes: filled to break the \
                 claim, everything on it would be refused its next write",
            ),
            id: format!("storage:room/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            // Under nine tenths of what it can hold, as the check that runs
            // every day says, run once under its confinement (Q-296).
            check: runs("pool-room"),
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
/// pool's device is there at all: without it the start would wait out the
/// device's ten seconds, at every question of a daemon that asks again until
/// the machine settles, for an answer that is no then as now.
fn service_runs(name: &str, what: &str) -> Check {
    Check::CommandSucceeds {
        argv: vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "[ -e {} ] && systemctl start {}",
                quoted(&format!("/dev/disk/by-label/{name}")),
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
    fn a_pool_nothing_is_mounted_from_claims_no_health_and_no_room() {
        // Read without the check step, which refuses such a pool: its health
        // is asked through where it is mounted, and there is nowhere.
        let config: crate::Config = serde_saphyr::from_str(
            "name: gw\nstorage:\n  pools:\n    - name: data\n      disks: 2\n      \
             subvolumes: []\n",
        )
        .expect("read");
        let ids: Vec<String> = super::derive(&config).into_iter().map(|e| e.id).collect();
        assert!(ids.iter().any(|id| id == "storage:exists/data"), "{ids:?}");
        assert!(
            !ids.iter()
                .any(|id| id == "storage:scrubs/data" || id == "storage:trimmed/data"),
            "{ids:?}"
        );
    }
}

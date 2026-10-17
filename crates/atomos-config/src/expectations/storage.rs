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

use super::{Check, Expectation, Level, Origin, quoted};
use crate::schema::{Config, Mounted, Pool};

/// Four claims per pool, plus two per subvolume -- each where it is mounted,
/// by its own `mount` or by the service that keeps its state on it.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(storage) = &config.storage else {
        return Vec::new();
    };
    let mounted = storage.mounted(&config.services);
    let mut out = Vec::new();
    for pool in &storage.pools {
        let first = mounted.iter().find(|one| std::ptr::eq(one.pool, pool));
        out.extend(pool_claims(pool, first.map(|one| one.path.as_str())));
    }
    out.extend(mounted.iter().flat_map(subvolume_claims));
    out
}

/// Whether first-boot work is remembered, which a pool decides (Q-114): with
/// one there is somewhere to record that it happened, and the unit runs once;
/// without one it runs at every boot. An installation that re-ran it would
/// make a new machine id and new SSH host keys each time, which looks like a
/// network fault rather than a configuration one.
pub(super) fn first_boot(config: &Config) -> Expectation {
    let pool = config
        .storage
        .as_ref()
        .and_then(|storage| storage.pools.first());
    // The unit as systemd loaded it, drop-ins included. Not `systemctl show -p
    // ConditionPathExists`: conditions are not properties it prints, and that
    // answered nothing either way.
    let argv = vec![
        "systemctl".to_owned(),
        "cat".to_owned(),
        "atomos-first-boot.service".to_owned(),
    ];
    let needle = "ConditionPathExists=".to_owned();
    Expectation {
        id: "first_boot:runs_once".to_owned(),
        // What systemd loaded for the unit, which is the manager's report.
        level: Level::Two,
        origin: pool.map_or_else(
            || Origin::defaulted("storage.pools"),
            |pool| Origin::declared("storage.pools.name", pool.name.defined.line()),
        ),
        check: Check::Unbuilt {
            why: "whether a unit is to record the first boot, now that the machine ID is kept \
                  on the ESP and the host key in the vault, is asked in Q-149"
                .to_owned(),
            claim: Box::new(if config.remembers_its_first_boot() {
                Check::CommandOutputContains { argv, needle }
            } else {
                Check::CommandOutputExcludes { argv, needle }
            }),
        },
    }
}

fn pool_claims(pool: &Pool, first: Option<&str>) -> Vec<Expectation> {
    let name = &pool.name.value;
    let origin = Origin::declared("storage.pools.name", pool.name.defined.line());

    let mut out = vec![
        Expectation {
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
    out.extend(first.map(|first| {
        Expectation {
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
    }));

    out.push(Expectation {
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

fn subvolume_claims(one: &Mounted<'_>) -> Vec<Expectation> {
    let (subvolume, mount) = (one.subvolume, &one.path);
    vec![
        Expectation {
            id: format!("storage:mounted{mount}"),
            level: Level::Three,
            // Where the configuration says where it goes: its own mount, or
            // the service that keeps its state on it.
            origin: if one.field == "services.subvolume" {
                Origin::declared("services.subvolume", one.said.line)
            } else {
                Origin::declared("storage.pools.subvolumes.mount", one.said.line)
            },
            check: Check::CommandOutputContains {
                argv: findmnt(mount, "FSTYPE"),
                needle: "btrfs".to_owned(),
            },
        },
        Expectation {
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
                        "findmnt -n -o OPTIONS {} | tr , '\\n' | grep -qx {}",
                        quoted(mount),
                        quoted(&format!("subvol=/{}", subvolume.name.value))
                    ),
                ],
            },
        },
    ]
}

fn findmnt(mount: &str, field: &str) -> Vec<String> {
    vec![
        "findmnt".to_owned(),
        "-n".to_owned(),
        "-o".to_owned(),
        field.to_owned(),
        mount.to_owned(),
    ]
}

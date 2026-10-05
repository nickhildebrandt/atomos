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

use super::{Check, Expectation, Level, Origin};
use crate::schema::{Pool, Storage};

/// Four claims per pool, plus two per subvolume.
pub(super) fn derive(storage: Option<&Storage>) -> Vec<Expectation> {
    let Some(storage) = storage else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for pool in &storage.pools {
        out.extend(pool_claims(pool));
        out.extend(subvolume_claims(pool));
    }
    out
}

fn pool_claims(pool: &Pool) -> Vec<Expectation> {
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
            check: Check::CommandOutputContains {
                argv: btrfs_show(name),
                needle: format!("Total devices {}", pool.disks.value),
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
    out.push(Expectation {
        id: format!("storage:integrity/{name}"),
        level: Level::Three,
        origin: integrity_origin,
        // Mirrored, asked for as such: `RAID1` is also the start of RAID10 and
        // RAID1C3, all of them mirrored. Not "anything but single", which a
        // DUP profile -- two copies on one disk -- would have passed.
        check: if pool.enforce_integrity.value {
            Check::CommandOutputContains {
                argv: btrfs_df(pool),
                needle: "Data, RAID1".to_owned(),
            }
        } else {
            Check::CommandOutputContains {
                argv: btrfs_df(pool),
                needle: "Data, single".to_owned(),
            }
        },
    });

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

fn subvolume_claims(pool: &Pool) -> Vec<Expectation> {
    let mut out = Vec::new();
    for subvolume in &pool.subvolumes {
        let mount = &subvolume.mount.value;
        let origin = Origin::declared(
            "storage.pools.subvolumes.mount",
            subvolume.mount.defined.line(),
        );

        out.push(Expectation {
            id: format!("storage:mounted{mount}"),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: findmnt(mount, "FSTYPE"),
                needle: "btrfs".to_owned(),
            },
        });

        out.push(Expectation {
            id: format!("storage:subvol{mount}"),
            level: Level::Three,
            origin: Origin::declared(
                "storage.pools.subvolumes.name",
                subvolume.name.defined.line(),
            ),
            check: Check::CommandOutputContains {
                argv: findmnt(mount, "OPTIONS"),
                needle: format!("subvol=/{}", subvolume.name.value),
            },
        });
    }
    out
}

fn btrfs_show(name: &str) -> Vec<String> {
    vec![
        "btrfs".to_owned(),
        "filesystem".to_owned(),
        "show".to_owned(),
        name.to_owned(),
    ]
}

/// `btrfs filesystem df` needs a mount point rather than a label, so the
/// pool's first subvolume stands in for the pool.
fn btrfs_df(pool: &Pool) -> Vec<String> {
    let mount = pool
        .subvolumes
        .first()
        .map_or("/", |s| s.mount.value.as_str());
    vec![
        "btrfs".to_owned(),
        "filesystem".to_owned(),
        "df".to_owned(),
        mount.to_owned(),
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

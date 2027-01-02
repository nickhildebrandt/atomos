// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `storage` block, on ZFS ([decision 0054]).
//!
//! The interesting claim is the one `survives` makes: a pool that survives
//! any of its disks is laid out to survive exactly that many -- a mirror of
//! every member, or a RAIDZ of that parity -- because that is what makes a
//! checksum error repairable and a lost disk no loss; read from OpenZFS's own
//! vdev properties, so that a mirror of two and a spare is never taken for
//! a three-way mirror.
//!
//! Encryption is the same shape. Declaring it produces a claim that every
//! dataset atomos mounts from the pool is encrypted with `aes-256-gcm`, its
//! key loaded and written nowhere; not declaring it produces the claim that
//! none is, so that "we thought this pool was encrypted" is a question a
//! test can answer.
//!
//! An encrypted state pool claims its early key besides (Q-399): the
//! device vault's and the journal's datasets encrypted, each its own
//! encryption root, the key sealed where the pool keeps it and in no file,
//! and the order the machine opened them in -- the early key first, then
//! those two mounted, then the vault, then every other key of the pools.
//!
//! And what a machine with a pool is beside its pools: its host ID, which
//! every pool it imports carries, of its machine ID; the ARC held to its
//! share of the memory; `zed`, which says in the journal what the pools
//! went through; and ZFS's device, `/dev/zfs`, root's alone.
//!
//! [decision 0054]: ../../../../../docs/decisions/0054-zfs-the-one-filesystem.md

use std::fmt::Write as _;

use atomos_hardware::redundancy::Layout;
use atomos_yaml::Spanned;

use super::{
    Breaker, Check, Expectation, Level, Origin, Outcome, PathKind, Section, Why, answers, covered,
    dropped_in, quoted,
};
use crate::accounts::OF_THE_MOMENT;
use crate::schema::storage::mount_point::mount_unit;
use crate::schema::storage::role::Role;
use crate::schema::storage::{
    CHECKER, COMPATIBILITY, Dataset, EARLY_KEY_UNIT, ENCRYPTION, Made, Mounted, MountedDataset,
    Owner, Pool, RECORD, ROOT_PROPERTIES, ZED, ZED_RUNTIME, ZFS_DEVICE, ZFS_DEVICE_RULE, ZfsDevice,
    dataset, reserve_unit,
};
use crate::schema::units::Share;
use crate::schema::vault::{DEVICE_VAULT_MOUNT, EARLY_DIRECTORY, EARLY_UNIT};
use crate::schema::{Config, User, home_of};

pub(super) mod mounts;

/// Why a pool's being imported is not broken: everything mounted from it is
/// mounted from what is imported. Imported is the pool of its name whose GUID
/// the machine keeps as the one it created (Q-370), never another of its
/// name.
const IMPORTED: &str = "the pool imported, which every dataset mounted from it stands on: \
                        exported to break the claim, each would be unmounted from under the \
                        services that keep their state there";

/// Why a pool's health is not broken: shown failing on a machine of its
/// own started into the state, `a_mirror_started_without_a_member_is_imported_degraded_and_heals_once_it_is_back`.
const COUNTED: &str = "the pool's health as OpenZFS says it, which nothing short of a disk missing \
                       or failing changes: shown failing on a machine of its own, a mirror \
                       started with a member absent";

/// Why a pool's disks are not broken: shown failing on the same machine.
const SPANNED: &str = "how many disks the pool spans, which only a disk taken out changes: shown \
                       failing on a machine of its own, a mirror started with a member absent, \
                       which is resilvered once the member is back";

/// Why a pool's room is not broken: shown failing by the disk disturbance
/// (Q-265, Q-296), which fills the pool and starts its watch while it is
/// full, and again once it is emptied.
const ROOM: &str = "how full the pool is, which only writing to it changes: shown failing by the \
                    disk disturbance, which fills the pool until a write is refused, starts its \
                    watch while it is full, where it fails with its warning, and again once it \
                    is emptied, where it passes";

/// What `zed` says in the journal as it starts: ZFS's event daemon, its
/// version after it.
const ZED_STARTED: &str = "ZFS Event Daemon";

/// The host ID OpenZFS's module holds, as it says it to its own programs:
/// in hexadecimal, without leading noughts (`proc_dohostid`, `%lx`, of
/// `zone_get_hostid`).
const HOSTID_HELD: &str = "/proc/sys/kernel/spl/hostid";

/// Per pool: imported, its disks, its integrity, its alignment, its encryption, its key
/// written nowhere where it has one, its properties (its root's, its
/// `failmode` and its headroom), and eight of its health; per dataset it
/// declares, two -- each where it is mounted -- and a third where it writes
/// its properties (`holds` or `zfs`); per dataset atomos makes, its
/// root's owner and mode, and per person's home a filesystem holds, that it
/// is theirs; and once, its host ID, its ARC, `zed` and ZFS's device root's
/// alone.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    let datasets = config.datasets();
    for pool in &config.pools {
        let own: Vec<(String, bool)> = datasets
            .iter()
            .filter(|one| std::ptr::eq(one.pool, pool))
            .map(|one| (one.zfs_name(), one.encrypted.is_some()))
            .collect();
        out.extend(pool_claims(
            pool,
            &own,
            config.pool_key_unit(&pool.name.value).as_deref(),
        ));
        out.push(properties(pool, config.role(pool), &datasets));
        out.extend(pool.datasets.iter().filter_map(|declared| {
            let one = datasets
                .iter()
                .find(|one| std::ptr::eq(one.pool, pool) && one.name == declared.name.value)?;
            profile(one, declared)
        }));
        out.extend(health_claims(pool));
    }
    // Where the device vault is kept on the pool: the early key that
    // encrypts it, opened the way the vault opens.
    if let Some(pool) = config
        .early_key_pool()
        .filter(|_| config.device_vault_pool().is_some())
    {
        out.extend(early_claims(config, pool));
    }
    out.extend(config.mounted().iter().flat_map(dataset_claims));
    // A dataset at a person's home is asked as every home a dataset holds
    // is.
    out.extend(
        config
            .made()
            .iter()
            .filter(|made| config.person_at(&made.path).is_none())
            .map(owned),
    );
    out.extend(config.held_homes().into_iter().flat_map(home));
    if let (Some(first), Some(share)) = (config.pools.first(), &config.file_cache) {
        out.extend(machine_claims(first, share));
        out.extend(
            config
                .zfs_device()
                .into_iter()
                .flat_map(|device| zfs_device(first, device)),
        );
    }
    if let Some(holder) = config.state_holder() {
        out.push(reserved(config, holder));
    }
    out
}

/// The room the journal's, the device vault's and the kept state's
/// datasets keep on the state pool (Q-287, decision 0094), the rule stated
/// whole: each a `reservation` of at least what it is sized to -- the
/// journal's from the pool's size for the machine's journals, by the one
/// reckoning the act that sets it calls ([`atomos_journal::room::reservation`])
/// -- so that the rest of the pool filled leaves them theirs. Read back
/// through ZFS's library by `atomos-pools reserved`, asked the words the
/// reserve unit's `atomos-pools reserve` is: no shell, and no `zfs get`.
/// Broken by taking the reservations away; mended by the unit that sets
/// them, run again.
fn reserved(config: &Config, first: &Pool) -> Expectation {
    let name = &first.name.value;
    let reserved = config.reserved();
    let mut argv = vec![
        CHECKER.to_owned(),
        "reserved".to_owned(),
        name.clone(),
        config.journals().to_string(),
    ];
    for (one, size) in &reserved {
        argv.push(one.clone());
        argv.push(size.map_or_else(|| "journal".to_owned(), |size| size.to_string()));
    }
    Expectation {
        breaker: Breaker::Commands {
            breaks: reserved
                .iter()
                .map(|(one, _)| format!("zfs set reservation=none {}", quoted(one)))
                .collect::<Vec<_>>()
                .join(" && "),
            mends: format!("systemctl restart {}", quoted(&reserve_unit(name))),
            outcome: Outcome::Otherwise,
        },
        id: format!("storage:reserved/{name}"),
        level: Level::Three,
        origin: Origin::placed("pools.name", &first.name),
        check: Check::CommandSucceeds { argv },
    }
}

/// That the pool survives the disks it is laid out to survive
/// ([`Pool::layout`]), where it survives any: its one top-level device is
/// a mirror of as many members as it has, or a RAIDZ of that parity and as
/// many members -- read from OpenZFS's own vdev properties (vdevprops(7)),
/// `numchildren` of `mirror-0`, or `numchildren` and `parity` of
/// `raidz<n>-0`, so that a mirror of two and a spare is told apart from a
/// three-way mirror, and a RAIDZ created short of a member is no claim kept. None for a pool that
/// survives nothing, which has nothing of the kind to show.
fn integrity(pool: &Pool) -> Option<Expectation> {
    let name = &pool.name.value;
    let layout = pool.layout();
    // `zpool get` says the properties asked in the order they are asked,
    // one line each.
    let (properties, vdev, needle) = match layout {
        Layout::Stripe { .. } => return None,
        Layout::Mirror { members } => (
            "numchildren",
            "mirror-0".to_owned(),
            format!("numchildren\t{members}"),
        ),
        Layout::Parity { members, parity } => (
            "numchildren,parity",
            format!("raidz{parity}-0"),
            format!("numchildren\t{members}\nparity\t{parity}"),
        ),
    };
    let origin = match &pool.survives {
        Some(written) => Origin::placed("pools.survives", written),
        None => Origin::defaulted("pools.survives"),
    };
    Some(Expectation {
        breaker: Breaker::Unbreakable(
            Why::Data,
            "how the pool keeps its data: a disk detached to break the claim, the pool would be \
             resilvered whole when it came back",
        ),
        id: format!("storage:integrity/{name}"),
        level: Level::Three,
        origin,
        check: Check::CommandOutputContains {
            argv: vec![
                "zpool".to_owned(),
                "get".to_owned(),
                "-H".to_owned(),
                "-o".to_owned(),
                "property,value".to_owned(),
                properties.to_owned(),
                name.clone(),
                vdev,
            ],
            needle,
        },
    })
}

/// That the pool `pool` writes no block smaller than a disk of it writes
/// whole: the block shift of each of its top-level devices -- `ashift`,
/// OpenZFS's own vdev property (vdevprops(7)), of each device `zpool list
/// -v` shows one level below the pool, a mirror, a RAIDZ or a partition on
/// its own -- at least 12, 4 KiB, and at least the largest physical block
/// sysfs says of the disk of any of its leaves, as far as 64 KiB, the most
/// OpenZFS makes a pool's blocks (`ASHIFT_MAX`, 16), at least one leaf
/// read; as the creating act makes it (`atomos_pools_model::ashift`).
/// Broken by what sysfs says of the disk of its first leaf: a block of
/// 64 KiB, more than the block shift of a pool made on disks of smaller
/// blocks -- every disk of today's but a few -- read from a file bound
/// over the disk's own for a moment -- the pool is not touched -- and
/// mended by taking the file away.
fn aligned(pool: &Pool) -> Expectation {
    let name = quoted(&pool.name.value);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "leaf=$(zpool list -H -v -P -o name {name} | \
                 sed -n 's|^[[:space:]]*\\(/dev/[^[:space:]]*\\).*$|\\1|p' | head -n 1) && \
                 node=$(readlink -f \"$leaf\") && block=/sys/class/block/${{node#/dev/}} && \
                 {{ [ ! -e \"$block/partition\" ] || block=$block/..; }} && \
                 physical=\"$(readlink -f \"$block\")/queue/physical_block_size\" && \
                 printf '65536\\n' > /run/atomos-broken-physical && \
                 printf %s \"$physical\" > /run/atomos-broken-physical-at && \
                 mount --bind /run/atomos-broken-physical \"$physical\""
            ),
            mends: "umount \"$(cat /run/atomos-broken-physical-at)\" && \
                    rm /run/atomos-broken-physical /run/atomos-broken-physical-at"
                .to_owned(),
            outcome: Outcome::Otherwise,
        },
        id: format!("storage:aligned/{}", pool.name.value),
        level: Level::Three,
        origin: Origin::placed("pools.name", &pool.name),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "need=4096; leaves=0; \
                     for leaf in $(zpool list -H -v -P -o name {name} | \
                     sed -n 's|^[[:space:]]*\\(/dev/[^[:space:]]*\\).*$|\\1|p'); do \
                     node=$(readlink -f \"$leaf\") && block=/sys/class/block/${{node#/dev/}} && \
                     {{ [ ! -e \"$block/partition\" ] || block=$(readlink -f \"$block/..\"); }} && \
                     physical=$(cat \"$block/queue/physical_block_size\") || exit 1; \
                     [ \"$physical\" -le \"$need\" ] || need=$physical; leaves=$((leaves + 1)); \
                     done; [ \"$leaves\" -gt 0 ] || exit 1; \
                     [ \"$need\" -le 65536 ] || need=65536; \
                     tops=\" $(zpool list -v -o name {name} | sed -n 's/^  \\([^ ][^ ]*\\).*/\\1/p' | \
                     tr '\\n' ' ')\"; \
                     zpool get -H -p -o name,value ashift {name} all-vdevs | {{ checked=0; \
                     while read -r vdev shift; do case \"$tops\" in *\" $vdev \"*) \
                     [ $((1 << shift)) -ge \"$need\" ] || exit 1; checked=$((checked + 1)) ;; esac; \
                     done; [ \"$checked\" -gt 0 ]; }}"
                ),
            ],
        },
    }
}

/// Each property atomos gives the pool `pool`, of `role`, in effect on the
/// running machine (decision 0054, Q-509, archreview-r7 item 4;
/// zfs-tuning §12.2's `storage:properties`), read back through ZFS's own
/// library by `atomos-pools properties` -- no shell, and no `zpool get` or
/// `zfs get` -- and judged there (`atomos_pools_model::acts::properties`):
/// its role's `failmode` ([`Role::failmode`]); every property of its root
/// ([`ROOT_PROPERTIES`]), which every dataset of it inherits -- `setuid`
/// and `devices` off among them, so that a person's own mount of a dataset
/// honours no set-user-ID file and no device node; and its headroom
/// ([`atomos_hardware::headroom`]), the share of the pool's room its
/// `refreservation` is, within a hundredth of that room: as written, or
/// the share of the medium the machine reads of the pool's own members'
/// disks, as the import made it -- not any share some medium keeps; and
/// each of its datasets' profile by what it holds (roadmap M19.20), as
/// its configuration gives it -- set by the start whose configuration
/// changed it, and a value set by hand since said there and left, which
/// this claim then fails on (D-20261223-0423-2); a dataset lost or not
/// made passed over, which its own claims say.
/// Broken by a root property set otherwise: `setuid` on.
fn properties(pool: &Pool, role: Role, datasets: &[MountedDataset<'_>]) -> Expectation {
    let name = &pool.name.value;
    let argv = properties_asked(
        pool,
        role,
        datasets.iter().filter(|one| one.pool.name.value == *name),
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("zfs set setuid=on {}", quoted(name)),
            mends: format!("zfs set setuid=off {}", quoted(name)),
            outcome: Outcome::Otherwise,
        },
        id: format!("storage:properties/{name}"),
        level: Level::Three,
        origin: match &pool.headroom {
            Some(written) => Origin::placed("pools.headroom", written),
            None => Origin::defaulted("pools.headroom"),
        },
        check: Check::CommandSucceeds { argv },
    }
}

/// The argument vector of `atomos-pools properties` for the pool `pool`,
/// of `role`, and `datasets` of it: its `failmode`, its headroom's share,
/// each property of its root, and each dataset's name with its properties
/// after it.
fn properties_asked<'a, 'b: 'a>(
    pool: &Pool,
    role: Role,
    datasets: impl Iterator<Item = &'a MountedDataset<'b>>,
) -> Vec<String> {
    let share = pool
        .headroom()
        .map_or_else(|| "standard".to_owned(), |written| written.to_string());
    let mut argv = vec![
        CHECKER.to_owned(),
        "properties".to_owned(),
        pool.name.value.clone(),
        role.failmode().to_owned(),
        share,
    ];
    argv.extend(
        ROOT_PROPERTIES
            .iter()
            .map(|(property, value)| format!("{property}={value}")),
    );
    for one in datasets {
        argv.push(one.zfs_name());
        argv.extend(
            one.properties
                .iter()
                .map(|(property, value)| format!("{property}={value}")),
        );
    }
    argv
}

/// That a dataset whose properties the configuration writes -- its `holds`,
/// or ZFS's own in its `zfs` block -- holds each of them on the running
/// machine (roadmap M19.20): `atomos-pools profile`, asked of it alone,
/// nothing of its pool's, read back through ZFS's own library. None for a
/// dataset that writes neither, whose profile, files of every kind, its
/// pool's `storage:properties` holds. Its place is the key that says its
/// properties: `holds`, or the first key its `zfs` block writes. Broken
/// by its `primarycache` set otherwise.
fn profile(one: &MountedDataset<'_>, declared: &Dataset) -> Option<Expectation> {
    let origin = profile_origin(declared)?;
    let cached = one
        .properties
        .iter()
        .find_map(|(property, value)| (*property == "primarycache").then_some(value.as_str()))
        .unwrap_or("all");
    let other = if cached == "none" { "all" } else { "none" };
    let name = one.zfs_name();
    Some(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("zfs set primarycache={other} {}", quoted(&name)),
            mends: format!("zfs set primarycache={cached} {}", quoted(&name)),
            outcome: Outcome::Otherwise,
        },
        id: format!("storage:profile/{name}"),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: [CHECKER.to_owned(), "profile".to_owned(), name]
                .into_iter()
                .chain(
                    one.properties
                        .iter()
                        .map(|(property, value)| format!("{property}={value}")),
                )
                .collect(),
        },
    })
}

/// Where a declared dataset says its properties: its `holds`, or the
/// first key its `zfs` block writes, in the block's order; none where it
/// says neither.
fn profile_origin(declared: &Dataset) -> Option<Origin> {
    fn key<T>(path: &str, value: Option<&Spanned<T>>) -> Option<Origin> {
        value.map(|written| Origin::placed(path, written))
    }
    if let Some(holds) = &declared.holds {
        return Some(Origin::placed("pools.datasets.holds", holds));
    }
    let zfs = declared.zfs.as_ref()?;
    let block = &zfs.value;
    let written = [
        key("pools.datasets.zfs.recordsize", block.recordsize.as_ref()),
        key("pools.datasets.zfs.compression", block.compression.as_ref()),
        key(
            "pools.datasets.zfs.primarycache",
            block.primarycache.as_ref(),
        ),
        key(
            "pools.datasets.zfs.secondarycache",
            block.secondarycache.as_ref(),
        ),
        key("pools.datasets.zfs.logbias", block.logbias.as_ref()),
        key(
            "pools.datasets.zfs.special_small_blocks",
            block.special_small_blocks.as_ref(),
        ),
        key("pools.datasets.zfs.quota", block.quota.as_ref()),
        key("pools.datasets.zfs.refquota", block.refquota.as_ref()),
        key("pools.datasets.zfs.direct", block.direct.as_ref()),
        key("pools.datasets.zfs.copies", block.copies.as_ref()),
        key("pools.datasets.zfs.sync", block.sync.as_ref()),
        key(
            "pools.datasets.zfs.redundant_metadata",
            block.redundant_metadata.as_ref(),
        ),
    ];
    // The block's own place where it wrote no key: a block the schema
    // refuses as empty, read before it is checked.
    Some(
        written
            .into_iter()
            .flatten()
            .next()
            .unwrap_or_else(|| Origin::placed("pools.datasets.zfs", zfs)),
    )
}

/// Whether the pool's members are on the disks its configuration allows
/// (Q-370): `atomos-pools recorded`, asked as the import asks it -- `internal`, or
/// `external` where the pool says so -- answers that the pool kept is the
/// machine's, which it refuses where a member of a pool that does not say
/// `external` is on a disk anybody can take out, or a member's GUID is on
/// two partitions.
fn carried(pool: &Pool) -> Expectation {
    let name = &pool.name.value;
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::Elsewhere,
            "a member on a disk anybody can take out is hardware put in; atomos-pools's own \
             tests show the refusal, on disks it is shown",
        ),
        id: format!("storage:carried/{name}"),
        level: Level::Three,
        origin: Origin::written(
            "pools.external",
            pool.external.as_ref().map(crate::schema::at),
        ),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "case \"$({CHECKER} recorded {} {})\" in 'recorded '*) ;; *) exit 1 ;; esac",
                    quoted(name),
                    if pool.is_external() {
                        "external"
                    } else {
                        "internal"
                    }
                ),
            ],
        },
    }
}

/// That the pool `name` is imported, and is the one the machine created:
/// its GUID the one kept for it in [`RECORD`] (Q-370).
fn imported(name: &str) -> Check {
    Check::CommandSucceeds {
        argv: vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "guid=$(zpool get -H -o value guid {pool}) && test -n \"$guid\" && grep -Fqx \
                 \"{name} $guid\" {RECORD}",
                pool = quoted(name),
            ),
        ],
    }
}

/// A pool's own claims: imported, its disks, its integrity, its alignment and, where atomos
/// mounts a dataset of it, its encryption -- in `datasets`, as ZFS names
/// them, each with whether it is encrypted -- and that `key`, the unit that
/// loads its own key where it has one ([`Config::pool_key_unit`]), holds it
/// no more.
fn pool_claims(pool: &Pool, datasets: &[(String, bool)], key: Option<&str>) -> Vec<Expectation> {
    let name = &pool.name.value;
    let origin = Origin::placed("pools.name", &pool.name);

    let mut out = vec![
        Expectation {
            breaker: Breaker::Unbreakable(Why::StoodOn, IMPORTED),
            id: format!("storage:imported/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: imported(name),
        },
        Expectation {
            breaker: Breaker::Unbreakable(Why::Elsewhere, SPANNED),
            id: format!("storage:disks/{name}"),
            level: Level::Three,
            origin: Origin::placed("pools.disks", &pool.disks),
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
    ];
    out.extend(integrity(pool));
    out.push(aligned(pool));
    out.push(carried(pool));
    if datasets.is_empty() {
        return out;
    }
    let origin_of_encryption = Origin::written(
        "pools.encrypted",
        pool.encrypted.as_ref().map(crate::schema::at),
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
        // The unit that loaded the pool's own key, where it has one: the
        // early key's datasets alone are claimed of their own unit
        // ([`early_claims`]).
        let unloaded = key.map_or_else(String::new, |unit| {
            format!("; [ ! -e {} ]", quoted(&format!("/run/credentials/{unit}")))
        });
        out.push(Expectation {
            // Its place written down as a file, for a moment, and taken back:
            // nothing is written there, and the key stays loaded.
            breaker: Breaker::Commands {
                breaks: format!("zfs set keylocation=file:///run/atomos-broken.key {first}"),
                mends: format!("zfs set keylocation=prompt {first}"),
                outcome: Outcome::Otherwise,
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
                         done{unloaded}",
                        listed(true),
                    ),
                ],
            },
        });
    }
    out
}

/// What an encrypted state pool claims of its early key (Q-399): the
/// datasets it opens encrypted, it kept in no file and held by no unit once
/// loaded, and the order the machine opened everything in.
fn early_claims(config: &Config, pool: &Pool) -> Vec<Expectation> {
    let name = &pool.name.value;
    let origin = Origin::written(
        "pools.encrypted",
        pool.encrypted.as_ref().map(crate::schema::at),
    );
    let early = config.early_datasets();
    let listed = early
        .iter()
        .map(|one| quoted(one))
        .collect::<Vec<_>>()
        .join(" ");
    let journal = early
        .first()
        .map_or_else(String::new, |first| quoted(first));
    vec![
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Data,
                "whether the device vault's and the journal's datasets are encrypted, which \
                 only writing each again changes",
            ),
            id: format!("storage:early_encrypted/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            // Each its own encryption root -- keyed by a key of its own, not
            // one it inherits -- with the cipher, its key loaded, raw.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "for dataset in {listed}; do \
                         [ \"$(zfs get -H -o value encryption,keystatus,keyformat,encryptionroot \
                         \"$dataset\" | tr '\\n' ' ')\" = \"{ENCRYPTION} available raw $dataset \" ] \
                         || exit 1; done"
                    ),
                ],
            },
        },
        Expectation {
            // The journal's key's place written down as a file, for a
            // moment, and taken back: nothing is written there, and the key
            // stays loaded.
            breaker: Breaker::Commands {
                breaks: format!("zfs set keylocation=file:///run/atomos-broken.key {journal}"),
                mends: format!("zfs set keylocation=prompt {journal}"),
                outcome: Outcome::Otherwise,
            },
            id: format!("storage:early_key_prompted/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            // Derived at every start from the unlock key that opened the
            // vault (decision 0258, as amended 2026-12-23), so given at the
            // prompt: every early dataset's key location is the prompt, and
            // the units that held the key ended -- the unit that loaded it
            // and the early unit.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "for dataset in {listed}; do \
                         [ \"$(zfs get -H -o value keylocation \"$dataset\")\" = prompt ] || exit 1; \
                         done; [ ! -e {credentials} ] && [ ! -e {EARLY_DIRECTORY} ]",
                        credentials = quoted(&format!("/run/credentials/{EARLY_KEY_UNIT}")),
                    ),
                ],
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Elsewhere,
                "the order this boot opened the pool's keys in, which only another boot \
                 changes: its check is shown failing on an order that does not hold by tests \
                 of its own",
            ),
            id: format!("storage:early_order/{name}"),
            level: Level::Three,
            origin,
            check: Check::CommandSucceeds {
                argv: vec!["sh".to_owned(), "-c".to_owned(), early_order(config)],
            },
        },
    ]
}

/// The order the machine opened its pools' keys in, as systemd says when
/// each unit got there, as a script `sh` runs: the early key opened, then
/// loaded, then the journal's and the device vault's datasets mounted, then
/// the vault open -- the keyring ready -- and only then every key the vault
/// derives loaded. Each moment is this boot's, in microseconds since it
/// started, and one never reached is nought, which fails.
#[must_use]
fn early_order(config: &Config) -> String {
    let at = |unit: &str, moment: &str| {
        format!(
            "$(systemctl show --property={moment} --value {})",
            quoted(unit)
        )
    };
    let entered = "ActiveEnterTimestampMonotonic";
    // Both: claimed only where the machine keeps a device vault, on this
    // pool.
    let mounted: Vec<String> = [crate::schema::journal::DIRECTORY, DEVICE_VAULT_MOUNT]
        .into_iter()
        .filter_map(mount_unit)
        .map(|unit| at(&unit, entered))
        .collect();
    let keyed: Vec<String> = config
        .pools
        .iter()
        .filter_map(|pool| config.pool_key_unit(&pool.name.value))
        .collect();
    let mut script = format!(
        "after() {{ [ \"$1\" -gt 0 ] && [ \"$2\" -gt 0 ] && [ \"$2\" -ge \"$1\" ]; }}; \
         unlocked={}; loaded={}; opened={}; after \"$unlocked\" \"$loaded\"",
        at(EARLY_UNIT, entered),
        at(EARLY_KEY_UNIT, "ExecMainExitTimestampMonotonic"),
        at(crate::schema::vault::KEYRING_UNIT, entered),
    );
    for mount in &mounted {
        let _ = write!(
            script,
            " && mounted={mount} && after \"$loaded\" \"$mounted\" && after \"$mounted\" \"$opened\""
        );
    }
    for unit in &keyed {
        let _ = write!(
            script,
            " && after \"$opened\" {}",
            at(unit, "ExecMainStartTimestampMonotonic")
        );
    }
    script
}

/// A pool looked after: its scrub's, its trim's, its error counters' and
/// its room's timers running, and each run once, under its own confinement,
/// to its end -- the scrub over the whole pool, the trim over every device
/// that takes a discard, the check finding every device healthy and the
/// room under nine tenths.
fn health_claims(pool: &Pool) -> Vec<Expectation> {
    let name = &pool.name.value;
    let origin = Origin::placed("pools.name", &pool.name);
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
                ("device-errors", None) => Breaker::Unbreakable(Why::Elsewhere, COUNTED),
                (_, None) => Breaker::Unbreakable(Why::Elsewhere, ROOM),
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
    let (declared, mount) = (one.dataset, &one.path);
    vec![
        Expectation {
            breaker: covered(mount),
            id: format!("storage:mounted{mount}"),
            level: Level::Three,
            // Where the configuration says where it goes: its own mount.
            origin: Origin::at("pools.datasets.path", one.said),
            // What is mounted there last, which is what everything that
            // looks there sees: another filesystem laid over the pool hides it.
            check: answers(&visible(mount, "FSTYPE"), "zfs"),
        },
        Expectation {
            breaker: covered(mount),
            id: format!("storage:dataset{mount}"),
            level: Level::Three,
            origin: Origin::placed("pools.datasets.name", &declared.name),
            // The dataset's whole name: `data/www` is not `data/www_old`.
            check: answers(
                &visible(mount, "SOURCE"),
                &dataset(&one.pool.name.value, &declared.name.value),
            ),
        },
    ]
}

/// The claims of a person's home a pool's dataset holds, at the home or
/// above it ([`Config::held_homes`]): the person's and closed, `0700`
/// ([`Owner::person`]): as the start made a home below a dataset's top
/// where it was not there; and as the start gives a dataset's top at every
/// start, until roadmap M6.39's dataset homes are made the measured way
/// ([`HOMES_MADE`](crate::schema::storage::HOMES_MADE)). Each of its owner,
/// its group and its mode is asked by the daemon itself, which says what it
/// found, by name, and what was wanted, and broken by the daemon's own
/// breaker of its kind, which puts back what it found. A departure is said,
/// and left as it is found (D-20261223-0423-2, D-20261226-1659).
fn home(person: &User) -> [Expectation; 3] {
    let name = &person.name.value;
    let path = home_of(name);
    let owner = Owner::person(name);
    let claim = |what: &str, check| Expectation {
        breaker: Breaker::OfItsKind,
        id: format!("storage:{what}{path}"),
        level: Level::Three,
        origin: Origin::placed("users.name", &person.name),
        check,
    };
    [
        claim(
            "owner",
            Check::FileOwner {
                path: path.clone(),
                owner: owner.user.to_owned(),
            },
        ),
        claim(
            "group",
            Check::FileGroup {
                path: path.clone(),
                group: owner.group.to_owned(),
            },
        ),
        claim(
            "mode",
            Check::FileMode {
                path: path.clone(),
                bits: owner.mode,
            },
        ),
    ]
}

/// A dataset atomos makes, its root directory owned as its module says and
/// of its mode -- root's, unless its module gives it to another -- on the
/// running machine: the dataset seen at its place, whose root it is, and
/// never a uid systemd hands to the next service it starts. Broken by
/// giving it to the first such uid, as a user of the moment that made it
/// would have; mended by giving it back to its owner at its mode.
fn owned(made: &Made<'_>) -> Expectation {
    let place = quoted(&made.path);
    let owner = made.owner;
    let wanted = format!("{}:{} {:o}", owner.user, owner.group, owner.mode);
    let first = OF_THE_MOMENT.start();
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("chown {first}:{first} {place}"),
            mends: format!(
                "chown {} {place} && chmod {:o} {place}",
                quoted(&format!("{}:{}", owner.user, owner.group)),
                owner.mode
            ),
            outcome: Outcome::Otherwise,
        },
        id: format!("storage:owned{}", made.path),
        level: Level::Three,
        origin: Origin::placed("pools.name", &made.pool.name),
        // The dataset's own root: what is seen there is the dataset, or the
        // directory under it would answer for it.
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "[ \"$({})\" = {} ] && [ \"$(stat -c '%U:%G %a' {place})\" = {} ]",
                    visible(&made.path, "SOURCE"),
                    quoted(&made.name),
                    quoted(&wanted)
                ),
            ],
        },
    }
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
/// state pool's line: its host ID, its ARC -- held to `share` per cent of
/// the memory, what `file_cache` says -- block cloning off, Direct I/O off,
/// and `zed` saying what the pools went through.
fn machine_claims(first: &Pool, file_cache: &Spanned<Share>) -> Vec<Expectation> {
    let origin = Origin::placed("pools.name", &first.name);
    let console = shipped(&origin);
    let share = file_cache.value.percent();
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
                outcome: Outcome::Otherwise,
            },
            id: "storage:hostid".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            // The last of the machine ID's four groups of eight digits that
            // is not all noughts, as `atomos-pools hostid` takes it: what the
            // C library reads of the file, as OpenZFS's programs read it
            // where they are not shown `/proc/sys`, and what OpenZFS's module
            // holds, as it says it to the rest -- in hexadecimal, without
            // leading noughts.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "id=$(cat /etc/machine-id) && for at in 25 17 9 1; do \
                         group=$(printf %s \"$id\" | cut -c \"$at-$((at + 7))\"); \
                         [ \"$group\" = 00000000 ] || break; done; [ \"$(hostid)\" = \"$group\" ] && \
                         [ \"$(cat {HOSTID_HELD})\" = \"$(printf %x \"$((0x$group))\")\" ]"
                    ),
                ],
            },
        },
        Expectation {
            // A most a page above the one derived, which OpenZFS takes at
            // once (`arc_tuning_update`): what the cache holds changes,
            // where writing nought would change the parameter's file alone.
            breaker: Breaker::Commands {
                breaks: format!("echo $(( {wanted} + 4096 )) > {arc}"),
                mends: format!("echo {wanted} > {arc}"),
                outcome: Outcome::Otherwise,
            },
            id: "storage:arc".to_owned(),
            level: Level::Three,
            origin: Origin::placed("file_cache", file_cache),
            // What the cache took, from its own statistics: the share of
            // what the kernel says the machine has, worked out as the ARC's
            // unit works it out at every start, and the least OpenZFS
            // derives beside it.
            check: Check::ArcLimits { share },
        },
        Expectation {
            // Cloning on again, which OpenZFS reads at every copy: the copy
            // then shares its blocks, and the pool counts them.
            breaker: Breaker::Commands {
                breaks: format!("echo 1 > {BLOCK_CLONING_PARAMETER}"),
                mends: format!("echo 0 > {BLOCK_CLONING_PARAMETER}"),
                outcome: Outcome::Otherwise,
            },
            id: "storage:block_cloning_off".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            // Off as the image gives it to the module (Q-510, as amended
            // on 2026-12-24: OpenZFS issue 19739), and a copy on a pool that
            // can clone shares no block.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    copied_not_cloned(COMPATIBILITY),
                ],
            },
        },
        Expectation {
            // Direct I/O on again, which OpenZFS reads at every request:
            // the write then goes straight to the pool's disk, and the pool
            // counts it.
            breaker: Breaker::Commands {
                breaks: format!("echo 1 > {DIRECT_IO_PARAMETER}"),
                mends: format!("echo 0 > {DIRECT_IO_PARAMETER}"),
                outcome: Outcome::Otherwise,
            },
            id: "storage:direct_io_off".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            // Off as the image gives it to the module (D-20261230-0913:
            // OpenZFS issues 20459 and 20257), and an `O_DIRECT` write is
            // made through the ARC.
            check: Check::CommandSucceeds {
                argv: vec!["sh".to_owned(), "-c".to_owned(), written_through_the_arc()],
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Said,
                "zed said so as it started, in this boot's journal",
            ),
            id: "storage:zed_said".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            // In the journal under its own name, as it says everything: what
            // it starts with, its version after it.
            check: Check::CommandOutputContains {
                argv: ["journalctl", "--boot", "--output=cat", "--identifier=zed"]
                    .map(str::to_owned)
                    .to_vec(),
                needle: ZED_STARTED.to_owned(),
            },
        },
        zed_runtime(origin),
    ]
    .into_iter()
    .chain(console)
    .collect()
}

/// How udev is told again what to make of ZFS's device: its rules read
/// anew, and the device's event replayed, waited for until udev has
/// handled it -- `change`, which applies the owner and mode of every rule
/// that matches, as `add` does.
const ZFS_DEVICE_REPLAYED: &str =
    "udevadm control --reload && udevadm trigger --settle --action=change /sys/class/misc/zfs";

/// Where [`zfs_device`]'s breaker lays atomos's rule aside: memory's, never
/// a directory udev reads rules from.
const ZFS_DEVICE_RULE_ASIDE: &str = "/run/atomos-broken-zfs.rules";

/// ZFS's device root's alone (attack-r35-1, roadmap M19.76): `0600`,
/// root's and its group's, as atomos's own rule of udev lays it after
/// OpenZFS's ([`ZFS_DEVICE_RULE`]) -- so that no account but root opens it,
/// and no delegation stored on a dataset, which whoever holds the disk sets
/// without its key, is any other account's to use -- and a character
/// device, the node the rule acts on and no file laid in its place. Each
/// asked by the test daemon itself, which reads the node's metadata and
/// runs no shell, and says what it found: `storage:zfs_device` its mode,
/// `storage:zfs_device_owner`, `_group` and `_kind` the rest, at every
/// start, from the state pool's line.
///
/// The mode is broken by OpenZFS's rule alone: atomos's laid aside and the
/// device's event replayed, which leaves it as OpenZFS opens it, `0666`;
/// mended by the rule put back and the event replayed again. The owner,
/// the group and the kind, which OpenZFS's rule leaves as atomos's does,
/// by the daemon's own breakers of their kinds, which put back what they
/// found.
///
/// Where the machine's backup's accounts open the device as themselves
/// ([`ZfsDevice::OpenForTheBackup`]), the image lays no rule, and the mode's
/// claim is not built: asked all the same, said with why where it does not
/// hold -- the word 00-backupzfsright takes away. Its owner, group and kind
/// are OpenZFS's, and asked as built.
fn zfs_device(first: &Pool, device: ZfsDevice) -> [Expectation; 4] {
    let origin = Origin::placed("pools.name", &first.name);
    let claim = |id: &str, breaker, check| Expectation {
        breaker,
        id: id.to_owned(),
        level: Level::Three,
        origin: origin.clone(),
        check,
    };
    let mode = Check::FileMode {
        path: ZFS_DEVICE.to_owned(),
        bits: 0o600,
    };
    [
        claim(
            "storage:zfs_device",
            Breaker::Commands {
                breaks: format!(
                    "mv {ZFS_DEVICE_RULE} {ZFS_DEVICE_RULE_ASIDE} && {ZFS_DEVICE_REPLAYED}"
                ),
                mends: format!(
                    "mv {ZFS_DEVICE_RULE_ASIDE} {ZFS_DEVICE_RULE} && {ZFS_DEVICE_REPLAYED}"
                ),
                outcome: Outcome::Otherwise,
            },
            match device {
                ZfsDevice::RootsAlone => mode,
                ZfsDevice::OpenForTheBackup => Check::Unbuilt {
                    why: "the backup's accounts act on the pools as themselves, through ZFS's \
                          delegations, which they use through /dev/zfs: it stays open to every \
                          account, as OpenZFS's rule leaves it, until they act through a service \
                          of root's that grants each act by a declared right \
                          (00-backupzfsright, zfs-device-open)"
                        .to_owned(),
                    claim: Box::new(mode),
                },
            },
        ),
        claim(
            "storage:zfs_device_owner",
            Breaker::OfItsKind,
            Check::FileOwner {
                path: ZFS_DEVICE.to_owned(),
                owner: "root".to_owned(),
            },
        ),
        claim(
            "storage:zfs_device_group",
            Breaker::OfItsKind,
            Check::FileGroup {
                path: ZFS_DEVICE.to_owned(),
                group: "root".to_owned(),
            },
        ),
        claim(
            "storage:zfs_device_kind",
            Breaker::OfItsKind,
            Check::PathIs {
                path: ZFS_DEVICE.to_owned(),
                kind: PathKind::CharacterDevice,
            },
        ),
    ]
}

/// `zed`'s process ID and its state where the build of OpenZFS placed them
/// (`--runstatedir`), in the runtime directory its unit has systemd make:
/// the process ID file names the process systemd started as the unit's
/// main one, as systemd says it over D-Bus, and the state file is beside.
///
/// The file's first line alone: `zed` writes its number into the file it
/// finds without truncating it, so one killed before it could remove it
/// leaves a longer number's tail on the line after.
fn zed_runtime(origin: Origin) -> Expectation {
    let pid = format!("/run/{ZED_RUNTIME}/zed.pid");
    let main = format!("systemctl show --property=MainPID --value {ZED}");
    Expectation {
        // Another process's number in its file, for a moment; mended by the
        // one systemd knows it by.
        breaker: Breaker::Commands {
            breaks: format!("printf '1\\n' > {pid}"),
            mends: format!("{main} > {pid}"),
            outcome: Outcome::Otherwise,
        },
        id: "storage:zed_runtime".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "main=$({main}) && [ \"$main\" -gt 0 ] && read -r named < {pid} && \
                     [ \"$named\" = \"$main\" ] && [ -f /run/{ZED_RUNTIME}/zed.state ]"
                ),
            ],
        },
    }
}

/// What OpenZFS ships for a person at the machine's console, claimed from
/// the state pool's line (R-108): its manual, the feature sets a pool is
/// made compatible by, and the scripts `zpool status -c` runs.
fn shipped(origin: &Origin) -> Vec<Expectation> {
    vec![
        // OpenZFS's manual, as everything it installs that belongs on a
        // machine is shipped (the owner, 2026-12-20): the pool's command
        // and the properties' page, found where `man` looks.
        Expectation {
            breaker: Breaker::Commands {
                breaks: "mv /usr/share/man/man7/zfsprops.7 /run/atomos-broken-zfsprops.7"
                    .to_owned(),
                mends: "mv /run/atomos-broken-zfsprops.7 /usr/share/man/man7/zfsprops.7".to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: "storage:manual".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            // `-w` asks where each page is, with no pager in the way; a page
            // it cannot find is a failure, not a path.
            check: Check::CommandSucceeds {
                argv: ["man", "-w", "zpool", "zfsprops"]
                    .map(str::to_owned)
                    .to_vec(),
            },
        },
        // And the feature sets `-o compatibility=` reads: a pool made with
        // the one every pool is created with (`POOL_PROPERTIES`) finds its
        // file and holds the property. On a file of
        // the machine's memory, never written to a disk, and destroyed
        // whatever happened.
        Expectation {
            breaker: Breaker::Commands {
                breaks: "mv /usr/share/zfs/compatibility.d /run/atomos-broken-compatibility.d"
                    .to_owned(),
                mends: "mv /run/atomos-broken-compatibility.d /usr/share/zfs/compatibility.d"
                    .to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: "storage:compatibility".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandSucceeds {
                argv: vec!["sh".to_owned(), "-c".to_owned(), compatible(COMPATIBILITY)],
            },
        },
        // And the scripts `zpool status -c` and `zpool iostat -c` run for
        // each disk, found where OpenZFS looks: `/etc/zfs/zpool.d`, links
        // into `/usr/libexec/zfs/zpool.d` (R-108). Asked of a pool on a file
        // of the machine's memory, as above.
        Expectation {
            breaker: Breaker::Commands {
                breaks: "mv /usr/libexec/zfs/zpool.d /run/atomos-broken-zpool.d".to_owned(),
                mends: "mv /run/atomos-broken-zpool.d /usr/libexec/zfs/zpool.d".to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: "storage:status_scripts".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandSucceeds {
                argv: vec!["sh".to_owned(), "-c".to_owned(), STATUS_SCRIPTS.to_owned()],
            },
        },
    ]
}

/// A pool made with `-o compatibility=<set>` on a file in `/run`, read
/// back and destroyed: what says the feature set `set` is where OpenZFS
/// looks for it. Not cached, not mounted, its file gone afterwards.
fn compatible(set: &str) -> String {
    format!(
        "file=/run/atomos-compatibility.img && pool=atomos-compatibility && \
         trap 'zpool destroy -f \"$pool\" 2>/dev/null; rm -f \"$file\"' EXIT && \
         truncate -s 64M \"$file\" && \
         zpool create -o compatibility={set} -o cachefile=none -m none \"$pool\" \"$file\" && \
         [ \"$(zpool get -H -o value compatibility \"$pool\")\" = {set} ]"
    )
}

/// OpenZFS's switch of block cloning, as the running module reads it.
const BLOCK_CLONING_PARAMETER: &str = "/sys/module/zfs/parameters/zfs_bclone_enabled";

/// A copy on a pool made with `-o compatibility=<set>` on a file in `/run`
/// -- block cloning among the set's features, enabled -- of a file of a
/// mebibyte, made the way a person and Files copy (`cp`, which asks the
/// kernel to clone and then to copy, `copy_file_range(2)`): the copy the
/// same as its original, the pool's count of cloned blocks nought after
/// it, and [`BLOCK_CLONING_PARAMETER`] nought. The file is random, so that no block
/// is small or compressible enough to be copied whatever the switch, and
/// the pool is synced before the copy, so that no block is dirty, which
/// would be copied too. Not cached, its file and its mount point gone
/// afterwards; what was read said, for a failure to show.
fn copied_not_cloned(set: &str) -> String {
    format!(
        "file=/run/atomos-block-cloning.img && pool=atomos-block-cloning && \
         at=/run/atomos-block-cloning && \
         trap 'zpool destroy -f \"$pool\" 2>/dev/null; rm -f \"$file\"; rmdir \"$at\" \
         2>/dev/null' EXIT && \
         truncate -s 64M \"$file\" && \
         zpool create -o compatibility={set} -o cachefile=none -m \"$at\" \
         \"$pool\" \"$file\" && \
         [ \"$(zpool get -H -o value feature@block_cloning \"$pool\")\" = enabled ] && \
         head -c 1048576 /dev/urandom > \"$at/original\" && zpool sync \"$pool\" && \
         cp \"$at/original\" \"$at/copy\" && zpool sync \"$pool\" && \
         cmp \"$at/original\" \"$at/copy\" && \
         cloned=$(zpool get -H -p -o value bcloneused \"$pool\") && \
         enabled=$(cat {BLOCK_CLONING_PARAMETER}) && \
         echo \"bcloneused $cloned zfs_bclone_enabled $enabled\" && \
         [ \"$cloned\" = 0 ] && [ \"$enabled\" = 0 ]"
    )
}

/// OpenZFS's switch of Direct I/O, as the running module reads it.
const DIRECT_IO_PARAMETER: &str = "/sys/module/zfs/parameters/zfs_dio_enabled";

/// An `O_DIRECT` write on a pool made on a file in `/run`, `dd`'s of four
/// random mebibytes into a new file, each request a mebibyte from a
/// page-aligned buffer -- where Direct I/O is on, OpenZFS 2.4.5 writes all
/// but the file's first record directly (`zfs_setup_direct`, `zfs_write`:
/// the first goes through the ARC as the file's block grows to a record)
/// --: the file read back the same as what was written, the pool's count
/// of blocks written directly (`direct_write_count` in its `iostats`)
/// nought after it, and [`DIRECT_IO_PARAMETER`] nought. Not cached, its
/// files and its mount point gone afterwards; what was read said, for a
/// failure to show.
fn written_through_the_arc() -> String {
    format!(
        "file=/run/atomos-direct-io.img && data=/run/atomos-direct-io.data && \
         pool=atomos-direct-io && at=/run/atomos-direct-io && \
         trap 'zpool destroy -f \"$pool\" 2>/dev/null; rm -f \"$file\" \"$data\"; \
         rmdir \"$at\" 2>/dev/null' EXIT && \
         truncate -s 64M \"$file\" && \
         zpool create -o cachefile=none -m \"$at\" \"$pool\" \"$file\" && \
         head -c 4194304 /dev/urandom > \"$data\" && \
         dd if=\"$data\" of=\"$at/written\" bs=1M oflag=direct status=none && \
         zpool sync \"$pool\" && cmp \"$data\" \"$at/written\" && \
         direct=$(awk '$1 == \"direct_write_count\" {{ print $3 }}' \
         \"/proc/spl/kstat/zfs/$pool/iostats\") && \
         enabled=$(cat {DIRECT_IO_PARAMETER}) && \
         echo \"direct_write_count $direct zfs_dio_enabled $enabled\" && \
         [ \"$direct\" = 0 ] && [ \"$enabled\" = 0 ]"
    )
}

/// Whether `zpool status -c upath` runs OpenZFS's script for a disk of a
/// pool on a file: its column there, and the file's path in it beside the
/// disk's own name. As root, which `zpool` refuses a script unless
/// `ZPOOL_SCRIPTS_AS_ROOT` says it may.
const STATUS_SCRIPTS: &str = "file=/run/atomos-status-scripts.img && pool=atomos-status-scripts && \
    trap 'zpool destroy -f \"$pool\" 2>/dev/null; rm -f \"$file\"' EXIT && \
    truncate -s 64M \"$file\" && \
    zpool create -o cachefile=none -m none \"$pool\" \"$file\" && \
    out=$(ZPOOL_SCRIPTS_AS_ROOT=1 zpool status -c upath \"$pool\") && \
    printf '%s\\n' \"$out\" | grep -qw upath && \
    [ \"$(printf '%s\\n' \"$out\" | grep -oF \"$file\" | wc -l)\" -ge 2 ] || \
    { printf '%s\\n' \"$out\"; exit 1; }";

/// A pool's timer of atomos's, `atomos-<what>-<pool>.timer`, active.
fn timer_active(name: &str, what: &str) -> Check {
    Check::unit_active(&format!("atomos-{what}-{name}.timer"))
}

/// A pool's service of atomos's started, and run to its end -- where the
/// pool is imported at all: without it the start would fail at once, for an
/// answer that is no then as now -- once in an asking, as systemd runs jobs
/// ([`Check::PoolServiceRuns`], roadmap M19.47).
fn service_runs(name: &str, what: &str) -> Check {
    Check::PoolServiceRuns {
        pool: name.to_owned(),
        service: format!("atomos-{what}-{name}.service"),
    }
}

/// A pool's timer stopped, and started again: its claim, `systemctl
/// is-active` run as a command, meets another answer.
fn timer_stopped(name: &str, what: &str) -> Breaker {
    super::stopped(format!("atomos-{what}-{name}.timer"), Outcome::Otherwise)
}

#[cfg(test)]
mod tests {
    use crate::schema::storage::Dataset;

    /// Verifies: roadmap M19.20 (a dataset's profile claim sits where the
    /// configuration says its properties). Technique: equivalence
    /// partitioning -- a dataset that says its properties by `holds`, by a
    /// key of its `zfs` block, and by an empty `zfs` block, which the
    /// schema refuses and a reading before the check still holds. Oracle:
    /// specification (the claim's place is the key that says them, or the
    /// block itself where it writes none; the interdiff review of
    /// poolproperties 5, finding 1). Breaker: the empty block's place named
    /// by another path.
    #[test]
    fn a_dataset_s_profile_is_placed_at_what_says_it_or_at_its_empty_block() {
        let read = |text: &str| -> Dataset { atomos_yaml::read(text).expect("read") };
        let place = |dataset: &Dataset| {
            super::profile_origin(dataset).map(|origin| (origin.field, origin.at))
        };
        let holds = read("name: db\npath: /db\nholds: database\n");
        assert_eq!(
            place(&holds),
            holds.holds.as_ref().map(|written| (
                "pools.datasets.holds".to_owned(),
                Some(crate::schema::at(written))
            ))
        );
        let keyed = read("name: db\npath: /db\nzfs:\n  logbias: throughput\n  copies: 2\n");
        let logbias = keyed
            .zfs
            .as_ref()
            .and_then(|zfs| zfs.value.logbias.as_ref())
            .expect("written");
        assert_eq!(
            place(&keyed),
            Some((
                "pools.datasets.zfs.logbias".to_owned(),
                Some(crate::schema::at(logbias))
            ))
        );
        let empty = read("name: db\npath: /db\nzfs: {}\n");
        let block = empty.zfs.as_ref().expect("an empty block is read");
        assert_eq!(
            place(&empty),
            Some((
                "pools.datasets.zfs".to_owned(),
                Some(crate::schema::at(block))
            ))
        );
        assert_eq!(place(&read("name: db\npath: /db\n")), None);
    }

    #[test]
    fn a_pool_nothing_is_mounted_from_claims_no_encryption() {
        // The check step refuses such a pool, so the machine read loses its
        // datasets after it: its encryption is asked of the datasets atomos
        // mounts, and there are none.
        let mut config = crate::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        path: /srv\n  - name: more\n    disks: 1\n    \
             datasets:\n      - name: more\n        path: /more\n",
        )
        .expect("read");
        for pool in &mut config.pools {
            pool.datasets.clear();
        }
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
        // The state pool keeps the journal, which is a dataset atomos mounts.
        assert!(
            ids.iter().any(|id| id == "storage:encrypted/data"),
            "{ids:?}"
        );
    }
}

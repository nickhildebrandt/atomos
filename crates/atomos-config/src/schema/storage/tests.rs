// SPDX-License-Identifier: Apache-2.0

//! The storage block read, refused and derived, held to its rules.

use atomos_journal::room::{FILLED_MOST, TESTED_JOURNALS, reservation};
use proptest::prelude::{prop_assert, proptest};

use super::{
    KEYRING_RESERVATION, MODELLED_OPENZFS, Promised, hides_the_system, least_holding, metaslabs,
    pool_room, pool_size, reservable, warned_from,
};
use crate::state::LEAST_ROOM;

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// What a device's labels and boot block take, as the ZFS On-Disk
/// Specification lays them: four labels of 256 KiB and 3.5 MiB.
const LABELS: u64 = 4 * (MIB / 4) + 3 * MIB + MIB / 2;

/// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: specification.
///
/// A small device's metaslabs: zfs(4)'s `zfs_vdev_min_ms_count`, 16,
/// under its default lower limit of 512 MiB, in what the labels and the
/// boot block leave -- but, as OpenZFS showed
/// (`data/openzfs/new-pools.txt`), none below 16 MiB, however few that
/// leaves.
#[test]
fn a_small_device_has_sixteen_metaslabs_at_least_and_none_below_16_mib() {
    // 64 MiB after the labels: 4 metaslabs of 16 MiB, not 16 of 4 MiB.
    assert_eq!(pool_size(64 * MIB + LABELS, 1), 64 * MIB);
    assert_eq!(pool_size(64 * MIB + LABELS - 1, 1), 48 * MIB);
    // Less than one metaslab of 16 MiB after the labels: none.
    assert_eq!(pool_size(16 * MIB + LABELS, 1), 16 * MIB);
    assert_eq!(pool_size(16 * MIB + LABELS - 1, 1), 0);
    // From 256 MiB after the labels, 16 metaslabs of 16 MiB or more.
    assert_eq!(pool_size(256 * MIB + LABELS - 1, 1), 15 * 16 * MIB);
    assert_eq!(pool_size(256 * MIB + LABELS, 1), 256 * MIB);
    // 512 MiB: 507.5 MiB after the labels, 31 metaslabs of 16 MiB; a
    // stripe's every device's.
    assert_eq!(pool_size(512 * MIB, 1), 496 * MIB);
    assert_eq!(pool_size(512 * MIB, 2), 992 * MIB);
    // Below 8 GiB after the labels, a metaslab under the default lower
    // limit; from there on, 512 MiB.
    assert_eq!(pool_size(8 * GIB + LABELS - 1, 1), 31 * 256 * MIB);
    assert_eq!(pool_size(8 * GIB + LABELS, 1), 8 * GIB);
}

/// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: specification.
///
/// A larger device's metaslabs: aimed at zfs(4)'s
/// `zfs_vdev_default_ms_count`, 200 -- at most that many, of the
/// smallest metaslab that gives no more, as OpenZFS showed
/// (`data/openzfs/new-pools.txt`) -- each of its
/// `zfs_vdev_default_ms_shift` (512 MiB) to `zfs_vdev_max_ms_shift`
/// (16 GiB), never more than `zfs_vdev_ms_count_limit`, 131072.
#[test]
fn a_device_s_metaslabs_are_aimed_at_two_hundred_within_their_limits() {
    // Up to 200 metaslabs of 512 MiB; at the room of a 201st, 1 GiB:
    // 101 of them, not 203 of 512 MiB.
    assert_eq!(pool_size(100 * GIB + LABELS - 1, 1), 199 * 512 * MIB);
    assert_eq!(pool_size(100 * GIB + LABELS, 1), 100 * GIB);
    assert_eq!(pool_size(201 * 512 * MIB + LABELS - 1, 1), 100 * GIB);
    assert_eq!(pool_size(203 * 512 * MIB + LABELS, 1), 101 * GIB);
    // Past 1608 GiB, no metaslab above 16 GiB: 401 of them, not 200 of
    // 32 GiB.
    assert_eq!(pool_size(6416 * GIB + LABELS, 1), 6416 * GIB);
    // 131072 metaslabs of 16 GiB at most; a 131073rd's room makes them
    // 65536 of 32 GiB, the default upper limit giving way.
    let limit = 131_072 * 16 * GIB;
    assert_eq!(pool_size(limit + LABELS - 1, 1), limit - 16 * GIB);
    assert_eq!(pool_size(limit + LABELS, 1), limit);
    assert_eq!(pool_size(limit + 16 * GIB + LABELS, 1), limit);
    assert_eq!(pool_size(limit + 32 * GIB + LABELS, 1), limit + 32 * GIB);
}

/// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: specification.
///
/// A device past zfs(4)'s `zfs_vdev_ms_count_limit` metaslabs of
/// `zfs_vdev_max_ms_shift`, a default upper limit, has larger
/// metaslabs, and is the pool's nearly whole: of 4 EiB, all but one
/// metaslab of 32 TiB, its room less that of its intent log's past half
/// the most slop.
#[test]
fn a_very_large_device_is_nearly_all_pool() {
    let partition: u64 = 1 << 62;
    let size = pool_size(partition, 1);
    assert_eq!(size, partition - (1 << 45));
    assert!(size > partition / 100 * 99);
    assert_eq!(pool_room(partition, 1), size - (1 << 45) - 64 * GIB);
    assert!(pool_room(partition, 1) > partition / 100 * 99);
}

/// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: reference
/// (OpenZFS 2.4.5's behaviour, data/openzfs/new-pools.txt).
///
/// Of metaslabs of 512 MiB a device has 200 where they fit; of 1 GiB or
/// more, 199 at most: room for 200 of 1 GiB is 100 of 2 GiB, whose
/// intent log's metaslab is the larger one.
#[test]
fn a_device_s_metaslabs_of_a_gibibyte_or_more_are_199_at_most() {
    assert_eq!(pool_size(100 * GIB + LABELS, 1), 100 * GIB);
    assert_eq!(pool_room(100 * GIB + LABELS, 1), 100 * GIB - 199 * 16 * MIB);
    assert_eq!(pool_size(200 * GIB + LABELS, 1), 200 * GIB);
    assert_eq!(pool_room(200 * GIB + LABELS, 1), 200 * GIB - 99 * 64 * MIB);
}

/// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: specification.
///
/// The datasets' room: the pool's size less its slop, a thirty-second
/// (zfs(4)'s `spa_slop_shift`) of the size without the metaslab zfs(4)
/// gives the intent log on a device of more than
/// `zfs_embedded_slog_min_ms`, 64 -- and, as OpenZFS showed
/// (`data/openzfs/new-pools.txt`), no less than 128 MiB, no more than
/// 128 GiB and no more than half the size.
#[test]
fn the_datasets_have_the_pool_less_its_slop() {
    // 496 MiB: a thirty-second is 15.5 MiB, the least slop 128 MiB.
    assert_eq!(pool_room(512 * MIB, 1), 368 * MIB);
    assert_eq!(pool_room(512 * MIB, 2), 864 * MIB);
    // 4 GiB: a thirty-second is the least slop.
    assert_eq!(pool_size(4 * GIB + LABELS, 1), 4 * GIB);
    assert_eq!(pool_room(4 * GIB + LABELS, 1), 4 * GIB - 128 * MIB);
    // 64 MiB: half of it is less than the least slop.
    assert_eq!(pool_room(64 * MIB + LABELS, 1), 32 * MIB);
    // 63 and 64 metaslabs of 512 MiB: no log, a thirty-second of all.
    assert_eq!(
        pool_room(63 * 512 * MIB + LABELS, 1),
        63 * 512 * MIB - 63 * 16 * MIB
    );
    assert_eq!(pool_room(32 * GIB + LABELS, 1), 31 * GIB);
    // 65: one is the log's, which the slop is no share of, and which is
    // no less the room's.
    let sixty_five = 65 * 512 * MIB;
    assert_eq!(pool_size(sixty_five + LABELS, 1), sixty_five);
    assert_eq!(pool_room(sixty_five + LABELS, 1), sixty_five - GIB);
    assert_eq!(pool_room(sixty_five + LABELS, 3), 3 * sixty_five - 3 * GIB);
    // 10 TiB: a thirty-second is past the most slop, 128 GiB.
    let ten = 10 << 40;
    assert_eq!(pool_size(ten + LABELS, 1), ten);
    assert_eq!(pool_room(ten + LABELS, 1), ten - 128 * GIB);
    // Five such: their logs' 80 GiB are past half the most slop, and
    // the room's only up to it.
    assert_eq!(pool_room(ten + LABELS, 5), 5 * ten - 80 * GIB - 64 * GIB);
    assert_eq!(pool_room(ten + LABELS, 4), 4 * ten - 128 * GIB);
}

/// What OpenZFS said of new pools, measured in a test guest by
/// atomos-cli's `new_pools::` QEMU test: a comment's lines, the
/// release's line `openzfs <release>`, and a line each pool
/// `pool <partition> <devices> size <bytes> used <bytes> available
/// <bytes>`.
const OPENZFS_SAID: &str = include_str!("../../../data/openzfs/new-pools.txt");

/// The release `said` names, and each of its lines the model differs
/// from, or that is of neither form or holds a word that is no number,
/// said as the test that fails on it says it.
fn differing_from(said: &str) -> (Option<&str>, Vec<String>) {
    let mut release = None;
    let mut differing = Vec::new();
    for line in said.lines().filter(|line| !line.starts_with('#')) {
        let words: Vec<&str> = line.split(' ').collect();
        match words[..] {
            ["openzfs", said] => release = Some(said),
            [
                "pool",
                partition,
                devices,
                "size",
                size,
                "used",
                used,
                "available",
                available,
            ] => {
                let numbers = [partition, devices, size, used, available]
                    .map(|word| word.parse::<u64>().ok());
                let [
                    Some(partition),
                    Some(devices),
                    Some(size),
                    Some(used),
                    Some(available),
                ] = numbers
                else {
                    differing.push(format!("{line}: a word is no number"));
                    continue;
                };
                let room = used.saturating_add(available);
                let modelled = (pool_size(partition, devices), pool_room(partition, devices));
                if modelled != (size, room) {
                    differing.push(format!(
                        "{line}: OpenZFS's size {size} and room {room}, the model's {} and {}",
                        modelled.0, modelled.1
                    ));
                }
            }
            _ => differing.push(format!("{line}: a line of neither form")),
        }
    }
    (release, differing)
}

/// Verifies: REQ-STORAGE-316. Technique: equivalence partitioning, a
/// pool the model agrees with, one it differs from, a word that is no
/// number and a line of neither form. Oracle: specification (the
/// golden's header).
#[test]
fn a_pool_the_model_differs_from_is_said() {
    let (release, differing) = differing_from(
        "# a comment\n\
         openzfs 9.9\n\
         pool 1 1 size 0 used 0 available 0\n\
         pool 1 1 size 1 used 0 available 0\n\
         pool x 1 size 0 used 0 available 0\n\
         zpool 1\n",
    );
    assert_eq!(release, Some("9.9"));
    assert_eq!(
        differing,
        [
            "pool 1 1 size 1 used 0 available 0: OpenZFS's size 1 and room 0, \
             the model's 0 and 0",
            "pool x 1 size 0 used 0 available 0: a word is no number",
            "zpool 1: a line of neither form",
        ]
    );
}

/// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: reference
/// (OpenZFS 2.4.5's answers, kept in data/openzfs/new-pools.txt).
///
/// For every pool OpenZFS was asked to create, the size `zpool get`
/// said is the model's [`pool_size`], and its root dataset's `used`
/// and `available` together are the model's [`pool_room`]; the
/// release that said them is the one the model names. Every line that
/// differs is said before the test fails.
#[test]
fn a_new_pool_s_size_and_room_are_what_openzfs_said_of_it() {
    let (release, differing) = differing_from(OPENZFS_SAID);
    assert_eq!(
        release,
        Some(MODELLED_OPENZFS),
        "the release that was asked"
    );
    assert!(
        differing.is_empty(),
        "the model differs from OpenZFS:\n{}",
        differing.join("\n")
    );
}

/// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: invariant.
///
/// Each of the model's steps up to 2 PiB a device -- the least
/// metaslab, the least metaslab count, the least slop, the default
/// lower limit, the intent log, the aim of 200, the upper limit, the
/// most slop -- is one where a larger partition still has as much as a
/// smaller, of as many devices as a pool may have. At the step past it,
/// where the metaslabs first grow for `zfs_vdev_ms_count_limit`, the
/// size still does not fall of any count of devices, nor the room of
/// one or two, whose intent logs stay within half the most slop; of 64
/// it may ([`super::pool_room`]).
#[test]
fn a_pool_s_size_and_room_never_shrink_at_a_step_of_the_model() {
    for step in [
        16 * MIB,
        256 * MIB,
        4 * GIB,
        8 * GIB,
        32 * GIB,
        65 * 512 * MIB,
        201 * 512 * MIB,
        1608 * GIB,
        4096 * GIB,
    ] {
        for devices in [1, 2, 64] {
            let (below, at) = (step + LABELS - 1, step + LABELS);
            assert!(
                pool_size(below, devices) <= pool_size(at, devices),
                "{step}"
            );
            assert!(
                pool_room(below, devices) <= pool_room(at, devices),
                "{step}"
            );
        }
    }
    let past = 131_073 * 16 * GIB + LABELS;
    assert_eq!(metaslabs(past - 1), (131_072, 34));
    assert_eq!(metaslabs(past), (65_536, 35));
    for devices in [1, 2, 3, 64] {
        assert!(
            pool_size(past - 1, devices) <= pool_size(past, devices),
            "{devices}"
        );
    }
    for devices in [1, 2] {
        assert!(
            pool_room(past - 1, devices) <= pool_room(past, devices),
            "{devices}"
        );
    }
}

/// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: invariant.
///
/// No partition and no count of devices makes the model panic: what no
/// `u64` says saturates, and nothing of a partition the labels fill is
/// the pool's.
#[test]
fn a_pool_s_size_and_room_are_said_of_every_partition_and_count() {
    for partition in [0, LABELS] {
        assert_eq!(pool_size(partition, 64), 0);
        assert_eq!(pool_room(partition, 64), 0);
    }
    assert_eq!(pool_size(512 * MIB, 0), 0);
    assert_eq!(pool_room(512 * MIB, 0), 0);
    assert_eq!(pool_size(u64::MAX, u64::MAX), u64::MAX);
    assert_eq!(pool_room(u64::MAX, u64::MAX), u64::MAX);
    // The largest device: 131071 metaslabs of 128 TiB, its log's one
    // past half the most slop.
    let metaslab: u64 = 1 << 47;
    assert_eq!(pool_size(u64::MAX, 1), 131_071 * metaslab);
    assert_eq!(pool_room(u64::MAX, 1), 131_070 * metaslab - 64 * GIB);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-STORAGE-316. Technique: property. Oracle: invariant.
    ///
    /// Over every partition up to 2 PiB, the room never falls as the
    /// partition grows, of as many devices as a pool may have: what the
    /// search for the least partition ([`least_holding`]) stands on,
    /// past the range of its own property too. Past 2 PiB, where the
    /// metaslabs grow for `zfs_vdev_ms_count_limit`, it may
    /// ([`super::pool_room`]): the search may try a partition there,
    /// but its answer can be other than the least only for datasets
    /// that reserve more than a pool of 2 PiB a device holds.
    #[test]
    fn a_larger_partition_never_has_less_room(
        smaller in 0u64..=(2 << 50),
        more in 0u64..=(2 << 50),
        devices in 1u64..=64,
    ) {
        let larger = (smaller + more).min(2 << 50);
        prop_assert!(pool_room(smaller, devices) <= pool_room(larger, devices));
    }

    /// Verifies: REQ-STORAGE-316. Technique: property. Oracle: invariant.
    ///
    /// Over every partition a `u64` says, the pool's size never falls
    /// as the partition grows, of any count of devices: past 2 PiB a
    /// device its metaslabs grow, but hold the same bytes at each
    /// doubling.
    #[test]
    fn a_larger_partition_never_makes_a_smaller_pool(
        smaller: u64,
        more: u64,
        devices: u64,
    ) {
        let larger = smaller.saturating_add(more);
        prop_assert!(pool_size(smaller, devices) <= pool_size(larger, devices));
    }
}

#[test]
fn no_dataset_is_mounted_over_a_place_the_services_keep_state_in() {
    // Decision 0094: every place's dataset is the image's, and one a
    // configuration declares there would hide what a service keeps.
    for place in crate::state::PLACES {
        let path = place.path;
        assert!(
            hides_the_system(path).is_some_and(|(hidden, itself)| hidden == path && itself),
            "{path}"
        );
        assert!(
            hides_the_system(&format!("{path}/below")).is_some(),
            "{path}"
        );
    }
}

/// A machine whose state pool is `data`, of `disks` members surviving
/// `survives` where it is written -- the table's number where not --
/// and, where `vault` says, encrypted with a key of the vault's, opened
/// at boot, so that it keeps the device vault there too.
fn pooled((disks, survives): (u32, Option<u8>), vault: bool) -> crate::schema::Config {
    let encrypted = if vault { "    encrypted: true\n" } else { "" };
    let survives = survives.map_or_else(String::new, |survives| {
        format!("    survives: {survives}\n")
    });
    let mut source = format!(
        "pools:\n  - name: data\n    disks: {disks}\n{survives}{encrypted}    holds: \
         [state]\n    datasets:\n      - name: srv\n        path: /srv\n  - name: tank\n    \
         disks: 1\n    datasets:\n      - name: more\n        path: /more\n"
    );
    if vault {
        source.push_str("vault:\n  unlock: passphrase\n");
    }
    crate::recommended::alone("gw.atomos.yaml", "gw", &source).expect("the fixture reads")
}

/// [`pooled`] of one disk.
fn config(vault: bool) -> crate::schema::Config {
    pooled((1, None), vault)
}

/// Verifies: REQ-STORAGE-353, REQ-BACKUP-214. Requirement: a pool has
/// a key unit exactly where it holds a dataset of its own key.
/// Technique: partition -- an encrypted pool with a declared dataset,
/// one with a project service's place alone, one whose datasets are
/// the early key's alone (the state pool of a router), a plain pool
/// beside an encrypted one, and a pool the configuration does not
/// declare. Oracle: specification (Q-369, Q-399: the journal's and the
/// places' datasets are the early key's, a declared dataset's and a
/// service's the pool's own).
#[test]
fn a_pool_has_a_key_unit_where_it_holds_a_dataset_of_its_own_key() {
    let declared = config(true);
    assert_eq!(
        declared.pool_key_unit("data").as_deref(),
        Some("atomos-pool-key-data.service")
    );
    // Plain, beside the encrypted state pool.
    assert_eq!(declared.pool_key_unit("tank"), None);
    assert_eq!(declared.pool_key_unit("none"), None);
    assert_eq!(config(false).pool_key_unit("data"), None);
    let alone = |source: &str| {
        crate::recommended::alone("gw.atomos.yaml", "gw", source).expect("the fixture reads")
    };
    let early_alone = alone(
        "pools:\n  - name: state\n    disks: 2\n    encrypted: true\n    holds: [state]\n  - \
         name: tank\n    disks: 1\n    datasets:\n      - name: more\n        path: /more\nvault:\n  \
         unlock: passphrase\n",
    );
    assert!(
        early_alone
            .datasets()
            .iter()
            .filter(|one| one.pool.name.value == "state")
            .all(|one| one.encrypted == Some(super::Key::Early)),
        "the case's state pool's datasets are the early key's alone"
    );
    assert_eq!(early_alone.pool_key_unit("state"), None);
    assert_eq!(early_alone.pool_key_unit("tank"), None);
    // A service of the project's keeps what it writes on the pool's own
    // key (decision 0094, M3.22).
    let served = alone(
        "pools:\n  - name: state\n    disks: 2\n    encrypted: true\n    holds: [state]\n  - \
         name: tank\n    disks: 1\n    datasets:\n      - name: more\n        path: /more\nvault:\n  \
         unlock: passphrase\nservices:\n  - name: notes\n    command: [/usr/bin/true]\n",
    );
    assert_eq!(
        served.pool_key_unit("state").as_deref(),
        Some("atomos-pool-key-state.service")
    );
}

/// Verifies: REQ-BACKUP-162, REQ-STORAGE-353. Requirement: a restore
/// puts back the datasets of the pool's own key it backs up, read by the
/// one rule of that key ([`Key::Pool`]) the key unit is laid by -- so a
/// pool a restore puts anything back on is one with a key unit, and none
/// is said of a plain pool, which has no key at all. Technique:
/// partition -- the cases of the key unit's test, each pool, and a plain
/// pool holding the journal. Oracle: specification (Q-369, Q-399).
#[test]
fn a_restore_puts_back_the_pool_s_own_key_s_datasets_alone() {
    let alone = |source: &str| {
        crate::recommended::alone("gw.atomos.yaml", "gw", source).expect("the fixture reads")
    };
    let pools = "pools:\n  - name: state\n    disks: 2\n    encrypted: true\n    holds: \
                 [state]\n  - name: tank\n    disks: 1\n    encrypted: true\n    datasets:\n      \
                 - name: more\n        path: /more\nvault:\n  unlock: passphrase\n";
    let early_alone = alone(pools);
    let served = alone(&format!(
        "{pools}services:\n  - name: notes\n    command: [/usr/bin/true]\n"
    ));
    assert_eq!(early_alone.restored("state"), Vec::<&str>::new());
    assert_eq!(early_alone.restored("tank"), ["more"]);
    assert_eq!(served.restored("state"), ["notes"]);
    // A plain pool's datasets, the journal among them, have no key of
    // the pool's to be put back under.
    let plain = config(false);
    assert!(!plain.backed_up("data").is_empty(), "the journal is sent");
    assert_eq!(plain.restored("data"), Vec::<&str>::new());
    for (config, pool) in [
        (&early_alone, "state"),
        (&early_alone, "tank"),
        (&served, "state"),
        (&plain, "data"),
        (&config(true), "data"),
    ] {
        assert_eq!(
            !config.restored(pool).is_empty(),
            config.pool_key_unit(pool).is_some(),
            "{pool}"
        );
    }
}

#[test]
fn a_pool_s_room_is_counted_by_its_layout() {
    // As `atomos-pools` lays members out (`Layout`): `zpool get size`
    // counts a stripe's and a RAIDZ's every member, a mirror's one; the
    // datasets have a stripe's every member, a mirror's one, a RAIDZ's
    // all but its parity.
    for (disks, survives, sized, room) in [
        (1, None, 1, 1),
        (3, Some(0), 3, 3),
        (2, None, 1, 1),
        (3, None, 1, 1),
        (3, Some(1), 3, 2),
        (4, None, 4, 2),
        (6, Some(1), 6, 5),
    ] {
        let config = pooled((disks, survives), false);
        let layout = config.journal_pool().expect("a pool").layout();
        assert_eq!(
            (layout.sized_members(), layout.data_members()),
            (sized, room),
            "{disks} {survives:?}"
        );
    }
    // The journal's tenth and the device vault's 64 MiB: whatever the
    // layout, the least member keeps them with room left, and one
    // mebibyte less does not -- but where the least a pool is keeps
    // them, as a stripe of two does.
    for (layout, devices, least) in [
        ((2, None), 1, 677 * MIB),
        ((2, Some(0)), 2, crate::schema::vm::MINIMUM_POOL),
        ((4, None), 2, crate::schema::vm::MINIMUM_POOL),
    ] {
        let kept = pooled(layout, true);
        assert_eq!(kept.least_member("data"), least, "{layout:?}");
        assert!(reservable(least, devices) >= kept.reserved_on(least));
        assert!(kept.keeps_with_room_left(least), "{layout:?}");
        assert_eq!(
            kept.keeps_with_room_left(least - MIB),
            least == crate::schema::vm::MINIMUM_POOL,
            "{layout:?}"
        );
    }
    // The size `zpool` says is every device's: the journal's with it,
    // and the least room each of the clock's saved time and the timers'
    // records keeps.
    assert_eq!(
        pooled((2, Some(0)), false).reserved_on(512 * MIB),
        reservation(992 * MIB, TESTED_JOURNALS) + 2 * LEAST_ROOM
    );
}

#[test]
fn the_journal_s_tenth_fits_the_least_partition_a_pool_is() {
    // The second pool keeps nothing of the journal's.
    assert_eq!(
        config(true).least_member("tank"),
        crate::schema::vm::MINIMUM_POOL
    );
    // A journal sized by the pool -- what journald fills, a tenth, at
    // most 4 GiB, and the room of its writes above it -- fits in the
    // least partition a pool is, and with it the device vault's, and
    // the least room each of the clock's saved time and the timers'
    // records keeps, which every machine keeps.
    let tenth = config(true);
    let least = tenth.least_member("data");
    assert!(tenth.keeps_with_room_left(least));
    assert!(!tenth.keeps_with_room_left(least - MIB));
    // With room left (M19.83): the journal's and the services'
    // in the least a pool is, the device vault's beside them in 677 MiB.
    assert_eq!(
        config(false).least_member("data"),
        crate::schema::vm::MINIMUM_POOL
    );
    assert_eq!(least, 677 * MIB);
    assert_eq!(
        tenth.reserved_on(512 * MIB),
        reservation(496 * MIB, TESTED_JOURNALS) + KEYRING_RESERVATION + 2 * LEAST_ROOM
    );
    assert_eq!(
        tenth.reserved_on(1 << 50),
        4 * GIB + 512 * MIB + KEYRING_RESERVATION + 2 * LEAST_ROOM
    );
    assert_eq!(
        config(false).reserved_on(512 * MIB),
        reservation(496 * MIB, TESTED_JOURNALS) + 2 * LEAST_ROOM
    );
    // Without a pool, nothing is reserved and any pool is the least.
    let none = crate::recommended::alone("gw.atomos.yaml", "gw", "").expect("reads");
    assert_eq!(none.reserved_on(GIB), 0);
    assert_eq!(none.promised_on(GIB), None);
    assert!(none.keeps_with_room_left(0));
    assert_eq!(none.least_member("data"), crate::schema::vm::MINIMUM_POOL);
    // And a reservation no partition holds is said as one no disk is.
    assert_eq!(least_holding(|_| false), u64::MAX / MIB * MIB);
    // A reservation the least partition does not hold is searched for:
    // the partition found holds it, and one mebibyte less does not.
    let reserved = |_| 3 * GIB;
    let least = least_holding(|partition| reservable(partition, 1) >= reserved(partition));
    assert!(least > crate::schema::vm::MINIMUM_POOL);
    assert!(least.is_multiple_of(MIB));
    assert!(reservable(least, 1) >= reserved(least));
    assert!(reservable(least - MIB, 1) < reserved(least - MIB));
}

/// Verifies: M19.83 (row 3021f61746: a pool made a minute before
/// said nearly full by its reservations alone), REQ-OBSERVE-390.
/// Technique: boundary value analysis of what a pool keeps of its
/// room, at the row's warning and a per cent below it, of a room of
/// nothing, and of what ZFS can reserve at and a byte below what is
/// asked. Oracle: the catalogue's row `pool-room-used` (its warning at
/// eight tenths), which names this crate as its reader.
#[test]
fn a_pool_keeps_its_reservations_with_room_left_below_the_row_s_warning() {
    let row = &atomos_catalogue::runtime::rows::POOL_ROOM_USED;
    assert_eq!(warned_from(), 80);
    assert!(
        row.readers
            .iter()
            .any(|reader| reader.name == env!("CARGO_PKG_NAME"))
    );
    let promised = |kept, room, reservable| Promised {
        kept,
        headroom: 10,
        room,
        reservable,
    };
    assert!(promised(79, 100, u64::MAX).leaves_room());
    assert!(!promised(80, 100, u64::MAX).leaves_room());
    assert_eq!(promised(80, 100, u64::MAX).percent(), 80);
    assert_eq!(promised(5, 0, u64::MAX).percent(), 100);
    assert!(!promised(0, 0, u64::MAX).leaves_room());
    // What ZFS cannot reserve beside the headroom is never left room.
    assert!(promised(10, 1000, 20).leaves_room());
    assert!(!promised(10, 1000, 19).leaves_room());
}

#[test]
fn a_pool_s_backup_takes_its_own_datasets_and_never_the_device_vault() {
    // M19.6: every dataset the configuration declares on the pool, and
    // never the device vault, not even from the pool that keeps it
    // (Q-128, D-20261230-0900: a vault rolled back from a copy is an
    // attack) -- nor anything from a pool the configuration does not
    // declare.
    let vault = (
        crate::schema::vault::DEVICE_VAULT_DATASET,
        std::borrow::Cow::Borrowed(crate::schema::vault::DEVICE_VAULT_MOUNT),
    );
    let srv = ("srv", std::borrow::Cow::Borrowed("/srv"));
    let (plain, kept) = (config(false), config(true));
    for config in [&plain, &kept] {
        assert_eq!(
            config.backed_up("tank"),
            [("more", std::borrow::Cow::Borrowed("/more"))]
        );
        assert_eq!(config.backed_up("absent"), []);
        let data = config.backed_up("data");
        assert!(data.contains(&srv) && !data.contains(&vault), "{data:?}");
    }
    assert!(
        kept.device_vault_pool().is_some(),
        "the vault is kept on a pool"
    );
}

/// Verifies: REQ-CLUSTER-322. Technique: state transition -- a
/// machine without a seat, and with its seat laid. Oracle: the
/// coordinator's ruling 1 on the review of sitesgroup, decision 2 (a):
/// the member's state, whose counter counts its machine's starts and
/// not its content, is kept out of every restore path -- a place of the
/// machine's own state, never sent to the hub its restore takes copies
/// from.
#[test]
fn the_sites_member_s_state_is_kept_on_its_pool_and_never_sent_to_be_restored() {
    use crate::project::sitesgroup::{Seat, Seated, SitesGroup};
    let member = |config: &crate::schema::Config| {
        config
            .kept()
            .into_iter()
            .any(|kept| kept == super::Kept::Place(&crate::state::SITES_MEMBER))
    };
    let sent = |config: &crate::schema::Config| {
        config.backed_up("data").iter().any(|(name, path)| {
            name.contains("atomos-sites-member") || path.contains("atomos-sites-member")
        })
    };
    let mut seated = config(true);
    assert!(!member(&seated) && !sent(&seated), "no seat, no place");
    seated.sites_group = Some(SitesGroup {
        machine: "gw".to_owned(),
        seat: Seat::Member,
        seats: vec![Seated {
            machine: "gw".to_owned(),
            site: "berlin".to_owned(),
            seat: Seat::Member,
            addresses: vec![std::net::IpAddr::from([10, 0, 0, 1])],
        }],
        laid: true,
    });
    assert!(member(&seated), "the seat's place kept on its pool");
    assert!(!sent(&seated), "and never sent to be restored");
}

#[test]
fn a_machine_seals_its_host_key_with_ssh_on_and_no_device_vault_on_a_pool() {
    // Decision 0065: the key sealed to the TPM on the ESP where no pool
    // keeps a device vault; Q-128: kept in that vault where one does.
    let ssh = "users:\n  - name: nick\n    service: false\nnetworks:\n  - network: lan\nssh:\n  \
               reachable_from: [lan]\n  users:\n    - user: nick\n      keys: [generate]\n";
    let pool = "vault:\n  unlock: passphrase\npools:\n  - name: data\n    disks: 1\n    \
                encrypted: true\n    datasets:\n      - name: srv\n        \
                path: /srv\n";
    let read = |source: &str| {
        crate::recommended::on("networks:\n  - name: lan\n    internet: none\n", source)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    assert!(read(ssh).seals_its_host_key());
    let vaulted = read(&format!("{ssh}{pool}"));
    assert!(vaulted.device_vault_pool().is_some());
    assert!(!vaulted.seals_its_host_key());
    assert!(!config(false).seals_its_host_key(), "no SSH");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_larger_partition_never_holds_less(
        smaller in 0u64..(1 << 44),
        more in 0u64..(1 << 44),
        devices in 1u64..=64,
    ) {
        // What the search for the least partition stands on.
        let larger = smaller + more;
        prop_assert!(pool_size(smaller, devices) <= pool_size(larger, devices));
        prop_assert!(reservable(smaller, devices) <= reservable(larger, devices));
    }

    #[test]
    fn the_least_partition_holds_what_is_reserved_and_one_mebibyte_less_does_not(
        mebibytes in 0u64..(64 << 10),
        devices in 1u64..=8,
    ) {
        // The journal's tenth and as much again as a place keeps.
        let reserved = |partition: u64| {
            (pool_size(partition, devices) / 10).min(FILLED_MOST)
                + mebibytes * MIB
        };
        let least = least_holding(|partition| {
            reservable(partition, devices) >= reserved(partition)
        });
        prop_assert!(least.is_multiple_of(MIB));
        prop_assert!(reservable(least, devices) >= reserved(least));
        prop_assert!(
            least == crate::schema::vm::MINIMUM_POOL
                || reservable(least - MIB, devices) < reserved(least - MIB)
        );
    }

    #[test]
    fn the_least_member_of_a_pool_that_keeps_the_journal_holds_it(
        vault: bool,
        disks in 1u32..=8,
        survives in proptest::option::of(0u8..=3),
    ) {
        // Every number below the table's, which is all a file writes,
        // and the table's -- but where the table lays the disks out in
        // several devices, which `validate` refuses ([`not_built`]).
        let survives = survives.filter(|survives| {
            *survives < atomos_hardware::redundancy::bounds(disks).1
                && atomos_hardware::redundancy::spread(disks, *survives).is_none()
        });
        let kept = pooled((disks, survives), vault);
        let devices = u64::from(kept.journal_pool().expect("a pool").layout().data_members());
        let least = kept.least_member("data");
        prop_assert!(reservable(least, devices) >= kept.reserved_on(least));
        prop_assert!(kept.keeps_with_room_left(least));
        prop_assert!(
            least == crate::schema::vm::MINIMUM_POOL || !kept.keeps_with_room_left(least - MIB)
        );
    }
}

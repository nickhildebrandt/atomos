// SPDX-License-Identifier: Apache-2.0

//! The pools a file declares: disks, mount points and names.

use crate::common::projects::{alone, on};
use crate::common::refusals::expect_invalid;

#[test]
fn a_pool_has_one_disk_at_least_and_not_more_than_a_machine_has() {
    let pool = |disks: u32| {
        expect_invalid(&format!(
            "pools:\n  - name: data\n    disks: {disks}\n    \
             mirrored: false\n"
        ))
    };
    assert_eq!(pool(0).problem, "a pool with no disks");
    assert_eq!(pool(65).problem, "more disks than a machine plausibly has");
}

#[test]
fn a_pool_needs_at_least_one_disk_and_not_absurdly_many() {
    for (disks, why) in [(0, "none"), (65, "more than a machine has")] {
        let invalid = expect_invalid(&format!(
            "pools:\n  - name: data\n    disks: {disks}\n    datasets:\n      - name: srv\n        path: /srv\n"
        ));
        assert_eq!(invalid.field, "pools.disks", "for {disks} ({why})");
    }
}

#[test]
fn mount_points_that_need_normalising_are_rejected() {
    // A path the reader and the system can disagree about is worse than one
    // that is simply wrong.
    for bad in [
        "srv",
        "/srv/",
        "/srv//data",
        "/srv/../etc",
        "/srv/./data",
        "",
    ] {
        let invalid = expect_invalid(&format!(
            "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        path: {bad:?}\n"
        ));
        assert_eq!(invalid.field, "pools.datasets.path", "for {bad:?}");
    }
}

#[test]
fn pool_and_subvolume_names_must_be_identifiers() {
    let invalid = expect_invalid(
        "pools:\n  - name: Data\n    disks: 2\n    datasets:\n      - name: srv\n        path: /srv\n",
    );
    assert_eq!(invalid.field, "pools.name");

    let invalid = expect_invalid(
        "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: Srv\n        path: /srv\n",
    );
    assert_eq!(invalid.field, "pools.datasets.name");
}

#[test]
fn a_pool_s_name_is_short_enough_to_name_its_disks_partitions() {
    // Q-370: each member's partition is named `<pool>:<n>`, and a GPT entry
    // holds 36 characters -- so a pool's name is 32 at most.
    let pool = |name: &str| {
        format!(
            "pools:\n  - name: {name}\n    disks: 2\n    datasets:\n      \
             - name: srv\n        path: /srv\n"
        )
    };
    let longest = "p".repeat(32);
    let read = alone(&pool(&longest));
    assert!(read.is_ok(), "{:?}", read.err());
    let invalid = expect_invalid(&pool(&format!("{longest}q")));
    assert_eq!(invalid.field, "pools.name");
    assert!(
        invalid.remedy.contains("36 characters"),
        "{}",
        invalid.remedy
    );
}

#[test]
fn the_early_key_opens_the_journal_s_dataset_and_the_runtime_vault_s() {
    // Q-399: the datasets of an encrypted first pool needed before the
    // vault is open, as ZFS names them.
    let early = |unlock: &str, encrypted: bool| {
        alone(&format!(
            "{vault}pools:\n  - name: data\n    \
             disks: 1\n    mirrored: false\n    encrypted: {encrypted}\n    \
             datasets:\n      - name: srv\n        path: /srv\n",
            // A vault nothing reads is refused.
            vault = if encrypted {
                format!("vault:\n  unlock: {unlock}\n")
            } else {
                String::new()
            },
        ))
        .expect("should parse")
        .early_datasets()
    };
    // The timers' records too, which every machine keeps (roadmap M24.61):
    // systemd reads them as the timers start, before the vault is open.
    assert_eq!(
        early("passphrase", true),
        [
            "data/atomos-journal",
            "data/atomos-timers",
            "data/atomos-keyring"
        ]
    );
    // A vault the TPM opens keeps its runtime vault there as well
    // (decision 0258).
    assert_eq!(
        early("tpm", true),
        [
            "data/atomos-journal",
            "data/atomos-timers",
            "data/atomos-keyring"
        ]
    );
    // A plain first pool has no early key.
    assert_eq!(early("passphrase", false), Vec::<String>::new());
    // A sealed journal's sealing key is read as journald moves the journal
    // onto the pool, before the vault opens: its dataset has the early key
    // too (Q-439).
    let mut sealed = alone(
        "vault:\n  unlock: passphrase\npools:\n  - name: data\n    disks: 1\n    \
         mirrored: false\n    encrypted: true\n    datasets:\n      - name: srv\n        \
         path: /srv\n",
    )
    .expect("should parse");
    sealed.recipients = vec![
        atomos_vault::administrator::PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a key"),
    ];
    assert!(sealed.seals_its_journal());
    assert_eq!(
        sealed.early_datasets(),
        [
            "data/atomos-journal",
            "data/atomos-journal-sealing",
            "data/atomos-timers",
            "data/atomos-keyring"
        ]
    );
}

#[test]
fn the_state_pool_keeps_room_for_the_journal_and_the_runtime_vault() {
    // Q-287: the journal's sized by the machine from the pool (decision
    // 0100: no field); the runtime vault's 64 MiB where the machine keeps
    // one; and the timers' records' 16 MiB, which every machine keeps
    // (decision 0094, roadmap M24.61).
    let reserved = |source: &str| alone(source).expect("should parse").reserved();
    let pool = "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    \
                datasets:\n      - name: srv\n        path: /srv\n";
    let timers = (
        "data/atomos-timers".to_owned(),
        Some(atomos_config::state::TIMERS.reservation),
    );
    assert_eq!(
        reserved(pool),
        [("data/atomos-journal".to_owned(), None), timers.clone()]
    );
    assert_eq!(
        reserved(&format!(
            "vault:\n  unlock: passphrase\n{}",
            pool.replace(
                "mirrored: false\n",
                "mirrored: false\n    encrypted: true\n"
            )
        )),
        [
            ("data/atomos-journal".to_owned(), None),
            (
                "data/atomos-keyring".to_owned(),
                Some(atomos_config::schema::storage::KEYRING_RESERVATION)
            ),
            timers,
        ]
    );
    assert_eq!(reserved(""), Vec::new());
}

#[test]
fn each_kept_place_is_an_early_dataset_of_its_own_with_room_of_its_own() {
    // Decision 0094: a machine that hands out addresses keeps Kea's leases
    // in a dataset of the first pool's of their own, mounted where Kea
    // knows them, opened by the early key -- Kea does not wait for the
    // vault -- with room of its own and Kea's owner and mode; one that
    // keeps nothing has no such dataset (above).
    let leased = on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
         10\n    dhcp: 192.168.10.100-192.168.10.200\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n\
         pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    encrypted: true\n    \
         datasets:\n      - name: srv\n        path: /srv\n",
    )
    .expect("should parse");
    let kea = atomos_config::state::LEASES;
    assert_eq!(
        leased.early_datasets(),
        [
            "data/atomos-journal",
            "data/atomos-kea",
            "data/atomos-timers",
            "data/atomos-keyring"
        ]
    );
    assert!(
        leased
            .reserved()
            .contains(&("data/atomos-kea".to_owned(), Some(kea.reservation)))
    );
    let kept = leased
        .datasets()
        .into_iter()
        .find(|dataset| dataset.name == kea.dataset)
        .expect("Kea's leases' dataset");
    assert_eq!(kept.path, "/var/lib/kea");
    assert!(kept.noexec);
    assert_eq!(
        (kept.owner.user, kept.owner.group, kept.owner.mode),
        ("_kea", "_kea", 0o750)
    );
    assert_eq!(
        kept.because,
        "Kea's leases, in a dataset of its own on the pool data (decision 0094)"
    );
    // systemd's timers' records beside it (roadmap M24.61), where
    // systemd.timer(5) says it keeps them, root's as PID 1 makes them.
    let timers = atomos_config::state::TIMERS;
    let records = leased
        .datasets()
        .into_iter()
        .find(|dataset| dataset.name == timers.dataset)
        .expect("the timers' records' dataset");
    assert_eq!(records.path, "/var/lib/systemd/timers");
    assert!(records.noexec);
    assert_eq!(
        (records.owner.user, records.owner.group, records.owner.mode),
        ("root", "root", 0o755)
    );
    assert_eq!(
        records.because,
        "the timers' records, in a dataset of its own on the pool data (decision 0094)"
    );
}

#[test]
fn a_pool_s_members_are_on_the_machine_s_own_disks_unless_it_says_external() {
    // Q-370: the signed image carries whether a pool may be on a disk
    // anybody can take out -- off unless written, read with its line, and
    // nothing else than true or false.
    let pool = |more: &str| {
        format!(
            "pools:\n  - name: data\n    disks: 2\n{more}    datasets:\n      \
             - name: srv\n        path: /srv\n"
        )
    };
    let read = |source: &str| {
        let config = alone(source).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let pool = &config.pools[0];
        (
            pool.is_external(),
            pool.external
                .as_ref()
                .map(|external| (external.value, external.defined.line())),
        )
    };
    assert_eq!(read(&pool("")), (false, None));
    assert_eq!(read(&pool("    external: true\n")), (true, Some((true, 4))));
    assert_eq!(
        read(&pool("    external: false\n")),
        (false, Some((false, 4)))
    );
    assert!(matches!(
        alone(&pool("    external: usb\n")),
        Err(atomos_config::error::Error::Parse { .. })
    ));
}

#[test]
fn a_virtual_machine_s_pools_are_partitions_of_its_disk_and_no_other_machine_s_are() {
    // Decision 0141: the partitions the installer lays out on a virtual
    // machine's one disk, and a test around its image -- each pool's one
    // member, of its capacity, in the order `pools` declares them. A machine
    // that is not virtual has its pools on the disks the installer finds,
    // and no partition of a disk of its own.
    let pools = "pools:\n  - name: data\n    capacity: 8GiB\n    disks: 1\n    \
                 mirrored: false\n    datasets: [{ name: work, path: /srv/work }]\n  - name: \
                 cache\n    capacity: 1GiB\n    disks: 1\n    mirrored: false\n    datasets: \
                 [{ name: cache, path: /var/cache/runner }]\n";
    let vm = alone(&format!("target: vm\n{pools}")).expect("a virtual machine");
    let laid: Vec<(String, u64)> = vm
        .virtual_partitions()
        .into_iter()
        .map(|partition| (partition.pool, partition.bytes))
        .collect();
    assert_eq!(
        laid,
        [("data".to_owned(), 8 << 30), ("cache".to_owned(), 1 << 30)]
    );
    let installed = alone(
        "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    datasets: [{ name: \
         work, path: /srv/work }]\n",
    )
    .expect("an installed machine");
    assert!(!installed.pools.is_empty());
    assert_eq!(installed.virtual_partitions(), []);
}

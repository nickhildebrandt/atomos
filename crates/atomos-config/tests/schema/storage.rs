// SPDX-License-Identifier: Apache-2.0

//! The pools a file declares: disks, mount points and names.

use crate::common::projects::{alone, held_by, on};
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
fn the_early_key_opens_the_journal_s_dataset_and_the_device_vault_s() {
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
    // The clock's saved time and the timers' records are places every
    // machine keeps: systemd reads the records as the timers start, before
    // the vault is open (roadmap M24.61).
    assert_eq!(
        early("passphrase", true),
        [
            "data/atomos-journal",
            "data/atomos-timesync",
            "data/atomos-timers",
            "data/atomos-keyring"
        ]
    );
    // A vault the TPM opens keeps its device vault there as well
    // (decision 0258), beside the clock's saved time and the timers' records.
    assert_eq!(
        early("tpm", true),
        [
            "data/atomos-journal",
            "data/atomos-timesync",
            "data/atomos-timers",
            "data/atomos-keyring"
        ]
    );
    // A plain first pool has no early key.
    assert_eq!(early("passphrase", false), Vec::<String>::new());
}

#[test]
fn the_state_pool_keeps_room_for_the_journal_and_the_device_vault() {
    // Q-287: the journal's sized by the machine from the pool (decision
    // 0100: no field); the device vault's room where the machine keeps
    // one; and the clock's saved time's and the timers' records' room, the
    // least a place keeps, which every machine keeps (decision 0094,
    // roadmap M24.61).
    let reserved = |source: &str| alone(source).expect("should parse").reserved();
    let pool = "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    \
                datasets:\n      - name: srv\n        path: /srv\n";
    let clock = (
        "data/atomos-timesync".to_owned(),
        Some(atomos_config::state::CLOCK.reservation),
    );
    let timers = (
        "data/atomos-timers".to_owned(),
        Some(atomos_config::state::TIMERS.reservation),
    );
    assert_eq!(
        reserved(pool),
        [
            ("data/atomos-journal".to_owned(), None),
            clock.clone(),
            timers.clone()
        ]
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
            clock,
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
    // vault -- with room of its own and Kea's owner and mode; beside the
    // clock's saved time, which every machine keeps (above).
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
            "data/atomos-timesync",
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

#[test]
fn a_person_s_home_a_dataset_or_a_mount_holds_is_held_and_the_dataset_at_it_is_hers() {
    // At the home, or at a directory above it: either hides the home the
    // image made. A service account has none, and a filesystem beside the
    // homes holds none.
    let config = alone(
        "users:\n  - name: ada\n    shell: /bin/bash\n    service: false\n  - name: bea\n    \
         shell: /bin/bash\n    service: false\n  - name: cid\n    shell: /bin/bash\n    \
         service: false\n  - name: svc\n    service: true\n\
         mounts:\n  - path: /home/bea\n    label: work\n\
         pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    datasets:\n      \
         - name: ada\n        path: /home/ada\n      - name: svc\n        path: /home/svc\n      \
         - name: srv\n        path: /srv\n      - name: ad\n        path: /home/ad\n",
    )
    .expect("should parse");
    let held: Vec<&str> = config
        .held_homes()
        .iter()
        .map(|person| person.name.value.as_str())
        .collect();
    // In the order `users` declares them; `/home/ad` is no directory above
    // `/home/ada`.
    assert_eq!(held, ["ada", "bea"]);
    // Each at its filesystem's top: none below one, which the start makes;
    // of the two, the dataset's top is given at every start, the mount's
    // by its maker.
    assert!(config.homes_below().is_empty());
    let given: Vec<&str> = config
        .dataset_homes()
        .iter()
        .map(|person| person.name.value.as_str())
        .collect();
    assert_eq!(given, ["ada"]);
    let owners: Vec<(&str, &str, &str, u32)> = config
        .datasets()
        .iter()
        .filter(|one| one.pool.name.value == "data" && !one.name.starts_with("atomos-"))
        .map(|one| (one.path, one.owner.user, one.owner.group, one.owner.mode))
        .collect();
    assert_eq!(
        owners,
        [
            ("/home/ada", "ada", "ada", 0o700),
            ("/home/svc", "root", "root", 0o755),
            ("/srv", "root", "root", 0o755),
            ("/home/ad", "root", "root", 0o755),
        ]
    );
    assert_eq!(
        config
            .person_at("/home/ada")
            .map(|one| one.name.value.as_str()),
        Some("ada")
    );
    assert!(config.person_at("/home/svc").is_none());

    // A dataset at `/home` holds every person's home, and is itself root's.
    let all = alone(
        "users:\n  - name: ada\n    shell: /bin/bash\n    service: false\n  - name: bea\n    \
         shell: /bin/bash\n    service: false\n\
         pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    datasets:\n      \
         - name: homes\n        path: /home\n",
    )
    .expect("should parse");
    let held: Vec<&str> = all
        .held_homes()
        .iter()
        .map(|person| person.name.value.as_str())
        .collect();
    assert_eq!(held, ["ada", "bea"]);
    let below: Vec<&str> = all
        .homes_below()
        .iter()
        .map(|person| person.name.value.as_str())
        .collect();
    assert_eq!(below, ["ada", "bea"]);
    assert!(all.dataset_homes().is_empty());
    let homes = all
        .datasets()
        .into_iter()
        .find(|one| one.path == "/home")
        .expect("the homes' dataset");
    assert_eq!(homes.owner, atomos_config::schema::storage::MADE);
    // And a machine whose homes no filesystem holds holds none.
    let none = alone(
        "users:\n  - name: ada\n    shell: /bin/bash\n    service: false\n\
         pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    datasets:\n      \
         - name: srv\n        path: /srv\n",
    )
    .expect("should parse");
    assert!(none.held_homes().is_empty());
}

#[test]
fn a_person_s_home_on_an_encrypted_pool_is_held_as_not_built_at_its_dataset_s_line() {
    // Mounted once the pool has its key, after the start's rules gave each
    // home to its person, it stays root's (roadmap M6.39): said at the
    // first dataset that holds a home, at it or above it, and acknowledged
    // there.
    // An encrypted pool's key is kept in the vault, which a plain pool's
    // machine has nothing in.
    let machine = |encrypted: bool, home: &str| {
        let vault = if encrypted {
            "vault:\n  unlock: passphrase\n"
        } else {
            ""
        };
        format!(
            "users:\n  - name: ada\n    shell: /bin/bash\n    service: false\n{vault}\
             pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    encrypted: \
             {encrypted}\n    datasets:\n      - name: srv\n        path: /srv\n      \
             - name: ada\n        path: {home}\n"
        )
    };
    for home in ["/home/ada", "/home"] {
        let source = machine(true, home);
        let config =
            alone(&source).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let unbuilt = held_by(&config, "unbuilt-encrypted-home").expect("held");
        assert!(!unbuilt.in_the_project, "{unbuilt:?}");
        assert_eq!(
            unbuilt
                .warning
                .at
                .as_ref()
                .map(|(field, location)| (field.as_str(), location.line)),
            Some(("pools.datasets.path", 16)),
            "{home}"
        );
        for says in ["is not built yet", "Secret Service", "M6.39", "root's"] {
            assert!(unbuilt.warning.text.contains(says), "{says}: {unbuilt:?}");
        }
        let acknowledged = format!(
            "{source}acknowledge:\n  - warning: unbuilt-encrypted-home\n    digest: {}\n    \
             because: nobody logs in here until M6.39\n",
            unbuilt.warning.digest().expect("a held finding's")
        );
        let config =
            alone(&acknowledged).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            held_by(&config, "unbuilt-encrypted-home").is_none(),
            "{home}"
        );
    }
    // A plain pool's dataset is mounted before the rules, which give the
    // home to its person; and an encrypted pool's beside the homes holds
    // none.
    for (encrypted, home) in [(false, "/home/ada"), (false, "/home"), (true, "/home/ad")] {
        let config = alone(&machine(encrypted, home))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(config.encrypted_home().is_none(), "{encrypted} {home}");
        assert!(
            atomos_config::unbuilt::derive(&config)
                .iter()
                .all(|part| part.part.entry.id != "unbuilt-encrypted-home"),
            "{encrypted} {home}"
        );
    }
}

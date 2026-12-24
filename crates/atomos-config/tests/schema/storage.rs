// SPDX-License-Identifier: Apache-2.0

//! The pools a file declares: disks, mount points and names.

use crate::common::projects::{alone, on};
use crate::common::refusals::expect_invalid;

#[test]
fn a_pool_has_one_disk_at_least_and_not_more_than_a_machine_has() {
    let pool =
        |disks: u32| expect_invalid(&format!("pools:\n  - name: data\n    disks: {disks}\n"));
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
             disks: 1\n    encrypted: {encrypted}\n    \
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
    // A vault the TPM opens keeps its runtime vault there as well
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
fn the_state_pool_keeps_room_for_the_journal_and_the_runtime_vault() {
    // Q-287: the journal's sized by the machine from the pool (decision
    // 0100: no field); the runtime vault's room where the machine keeps
    // one; and the clock's saved time's and the timers' records' room, the
    // least a place keeps, which every machine keeps (decision 0094,
    // roadmap M24.61).
    let reserved = |source: &str| alone(source).expect("should parse").reserved();
    let pool = "pools:\n  - name: data\n    disks: 1\n    \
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
            pool.replace("disks: 1\n", "disks: 1\n    encrypted: true\n")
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
         pools:\n  - name: data\n    disks: 1\n    encrypted: true\n    \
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
                 datasets: [{ name: work, path: /srv/work }]\n  - name: \
                 cache\n    capacity: 1GiB\n    disks: 1\n    datasets: \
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
        "pools:\n  - name: data\n    disks: 1\n    datasets: [{ name: \
         work, path: /srv/work }]\n",
    )
    .expect("an installed machine");
    assert!(!installed.pools.is_empty());
    assert_eq!(installed.virtual_partitions(), []);
}

/// A pool of `disks` writing `survives`, or not, and the rest of `extra`
/// after it -- a dataset of its own where `extra` has none, as a pool is
/// mounted: what `validate` reads.
fn surviving(disks: u32, survives: Option<u8>, extra: &str) -> String {
    let survives = survives.map_or_else(String::new, |n| format!("    survives: {n}\n"));
    let datasets = if extra.contains("datasets:") {
        ""
    } else {
        "    datasets:\n      - name: srv\n        path: /srv\n"
    };
    format!("pools:\n  - name: data\n    disks: {disks}\n{survives}{extra}{datasets}")
}

/// The findings `validate` holds a configuration to, by identifier.
fn raised(config: &atomos_config::schema::Config) -> Vec<&'static str> {
    atomos_config::warnings::of_the_configuration(config)
        .iter()
        .map(atomos_config::warnings::Warning::id)
        .collect()
}

#[test]
fn survives_over_one_to_eight_disks_is_judged_against_the_table() {
    // Partitions of a written `survives` (oracle: Q-509's table and the
    // storage design's §5.1, "written: below it, acknowledged"): the number
    // atomos applies by itself -- the most the table says over the media --
    // written is the standard and refused; more is refused as only below
    // the table; less is held as a weakening. The boundaries are the
    // table's numbers -- four disks the one count whose media differ below
    // eleven, where 1 is a lowering and 2 the standard.
    let table: [(u32, (u8, u8)); 8] = [
        (1, (0, 0)),
        (2, (1, 1)),
        (3, (2, 2)),
        (4, (1, 2)),
        (5, (2, 2)),
        (6, (2, 2)),
        (7, (2, 2)),
        (8, (2, 2)),
    ];
    for (disks, (least, most)) in table {
        assert_eq!(atomos_hardware::redundancy::bounds(disks), (least, most));
        for survives in 0..=4u8 {
            let source = surviving(disks, Some(survives), "");
            let case = format!("{disks} disks, survives {survives}");
            if survives >= most {
                let refused = expect_invalid(&source);
                assert_eq!(refused.field, "pools.survives", "{case}");
                let why = if survives == most {
                    "the standard, written"
                } else {
                    "only below the table"
                };
                assert!(refused.problem.contains(why), "{case}: {}", refused.problem);
            } else {
                let config = alone(&source)
                    .unwrap_or_else(|error| panic!("{case}: {}", atomos_error::said(&error)));
                assert_eq!(config.pools[0].survives(), survives, "{case}");
                assert_eq!(config.pools[0].layout().survives(), survives, "{case}");
                assert!(
                    raised(&config).contains(&"pool-redundancy-lowered"),
                    "{case}"
                );
            }
        }
        // Not written: the most the table says, and nothing raised of it.
        let config = alone(&surviving(disks, None, "")).expect("the standard");
        assert_eq!(config.pools[0].survives(), most);
        assert!(!raised(&config).contains(&"pool-redundancy-lowered"));
    }
}

#[test]
fn a_lowered_pool_is_weighed_by_why_the_risk_analysis_needs_it_redundant() {
    // One finding for one cause: four disks surviving none raise the
    // lowering alone, never `pool-without-integrity` beside it; a database
    // on the pool is a reason the text names (zfs-tuning §10.4).
    let config = alone(&surviving(
        4,
        Some(0),
        "    datasets:\n      - name: db\n        path: /srv/db\n        holds: database\n",
    ))
    .expect("taken");
    let findings = atomos_config::warnings::of_the_configuration(&config);
    let lowered: Vec<_> = findings
        .iter()
        .filter(|warning| warning.id() == "pool-redundancy-lowered")
        .collect();
    assert_eq!(lowered.len(), 1);
    assert!(
        lowered[0].text.contains("a stripe of 4 disks"),
        "{}",
        lowered[0].text
    );
    assert!(
        lowered[0].text.contains("2 on rotational disks (RAIDZ2)"),
        "{}",
        lowered[0].text
    );
    assert!(
        lowered[0].text.contains("its dataset db holds a database"),
        "{}",
        lowered[0].text
    );
    assert_eq!(lowered[0].subject.as_deref(), Some("data"));
    assert!(!raised(&config).contains(&"pool-without-integrity"));
    // One disk holding a database: required redundant, and said so.
    let one = alone(&surviving(
        1,
        None,
        "    datasets:\n      - name: db\n        path: /srv/db\n        holds: database\n",
    ))
    .expect("taken");
    assert!(raised(&one).contains(&"pool-without-integrity"));
    assert!(
        !raised(&alone(&surviving(1, None, "")).expect("taken"))
            .contains(&"pool-without-integrity")
    );
}

#[test]
fn accelerate_says_something_or_is_refused() {
    // Each key true or false; `reads: false` the standard written; an
    // empty block nothing; a key it does not take refused by the reader.
    for (block, refused) in [
        ("metadata: true", None),
        ("metadata: false", None),
        ("sync: true", None),
        ("sync: false", None),
        ("reads: true", None),
        ("reads: false", Some("the standard written")),
        ("{}", Some("says nothing")),
    ] {
        let source = surviving(
            2,
            None,
            &format!("    accelerate: {{ {block} }}\n").replace("{ {} }", "{}"),
        );
        match refused {
            None => {
                let config = alone(&source)
                    .unwrap_or_else(|error| panic!("{block}: {}", atomos_error::said(&error)));
                assert!(
                    raised(&config).contains(&"unbuilt-pool-acceleration"),
                    "{block}"
                );
            }
            Some(problem) => {
                let invalid = expect_invalid(&source);
                assert_eq!(invalid.field, "pools.accelerate", "{block}");
                assert!(
                    invalid.problem.contains(problem),
                    "{block}: {}",
                    invalid.problem
                );
            }
        }
    }
    assert!(
        alone(&surviving(
            2,
            None,
            "    accelerate:\n      special: true\n"
        ))
        .expect_err("no key")
        .to_string()
        .contains("metadata")
    );
}

#[test]
fn a_dataset_s_workload_is_one_of_five_words_and_files_is_none_of_them() {
    for word in ["media", "archive", "database", "vm", "logs"] {
        let config = alone(&surviving(
            2,
            None,
            &format!(
                "    datasets:\n      - name: one\n        path: /srv/one\n        holds: {word}\n"
            ),
        ))
        .unwrap_or_else(|error| panic!("{word}: {}", atomos_error::said(&error)));
        let holds = config.pools[0].datasets[0]
            .holds
            .as_ref()
            .expect("written")
            .value;
        assert_eq!(holds.word(), word);
        assert!(raised(&config).contains(&"unbuilt-dataset-properties"));
    }
    // A zfs block alone is said at its own line.
    let tuned = alone(&surviving(
        2,
        None,
        "    datasets:\n      - name: one\n        path: /srv/one\n        zfs:\n          \
         recordsize: 1MiB\n",
    ))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unbuilt = atomos_config::warnings::of_the_configuration(&tuned)
        .into_iter()
        .find(|warning| warning.id() == "unbuilt-dataset-properties")
        .expect("said");
    assert_eq!(
        unbuilt.at.as_ref().map(|(field, _)| field.as_str()),
        Some("pools.datasets.zfs")
    );
    // Files of every kind are the general case: absence says it.
    assert!(
        alone(&surviving(
            2,
            None,
            "    datasets:\n      - name: one\n        path: /srv/one\n        holds: files\n"
        ))
        .is_err()
    );
}

/// The most a pool of `disks` survives by the ZFS research's decision
/// table (zfs-tuning §4.1, Q-509), over every medium and size its disks
/// may be: the oracle the property test holds `validate` to, written from
/// the table and not from the code.
fn the_table_s_most(disks: u32) -> u8 {
    match disks {
        0 | 1 => 0,
        2 => 1,
        // A RAIDZ3 of eleven; widths of eleven alone where no width from
        // six to ten divides the disks; dRAID3 of members of 16 TB.
        11 | 22 | 33 | 44 | 48.. => 3,
        _ => 2,
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Every pool the generator writes -- any count of disks, any
    /// `survives`, `accelerate` and dataset fields -- is taken or refused at
    /// a line with a reason; and its `survives` alone is judged as the
    /// table says ([`the_table_s_most`]): refused at or above the most,
    /// held below it (storage design §5.1).
    #[test]
    fn every_pool_is_taken_or_refused_at_a_line_with_its_reason(
        disks in 1u32..=64,
        survives in proptest::option::of(0u8..=5),
        accelerate in proptest::option::of((0usize..3, proptest::bool::ANY)),
        holds in proptest::option::of(0usize..6),
        compression in proptest::option::of(0usize..4),
    ) {
        use std::fmt::Write as _;
        let mut extra = String::new();
        if let Some((key, value)) = accelerate {
            let key = ["metadata", "sync", "reads"][key];
            let _ = writeln!(extra, "    accelerate:\n      {key}: {value}");
        }
        extra.push_str("    datasets:\n      - name: one\n        path: /srv/one\n");
        if let Some(holds) = holds {
            let word = ["media", "archive", "database", "vm", "logs", "files"][holds];
            let _ = writeln!(extra, "        holds: {word}");
        }
        if let Some(compression) = compression {
            let word = ["lz4", "zstd-19", "off", "zstd-20"][compression];
            let _ = writeln!(extra, "        zfs:\n          compression: {word}");
        }
        let source = surviving(disks, survives, &extra);
        match alone(&source) {
            Ok(_) => {}
            Err(atomos_config::error::Error::Invalid(invalid)) => {
                proptest::prop_assert!(invalid.location.line > 0, "{source}");
                proptest::prop_assert!(!invalid.problem.is_empty());
            }
            Err(atomos_config::error::Error::Parse { location, .. }) => {
                proptest::prop_assert!(location.is_some_and(|at| at.line > 0), "{source}");
            }
            Err(other) => proptest::prop_assert!(false, "{source}: {}", atomos_error::said(&other)),
        }
        // The pool alone, its `survives` held to the table: at or above
        // the most it says refused at its line, below it held as a
        // lowering, absent the most it says.
        let most = the_table_s_most(disks);
        let alone_of_it = surviving(disks, survives, "");
        match (survives, alone(&alone_of_it)) {
            (Some(written), Err(atomos_config::error::Error::Invalid(invalid))) => {
                proptest::prop_assert!(written >= most, "{alone_of_it}: {}", invalid.problem);
                proptest::prop_assert_eq!(invalid.field.as_str(), "pools.survives");
                proptest::prop_assert_eq!(invalid.location.line, 4);
            }
            (Some(written), Ok(config)) => {
                proptest::prop_assert!(written < most, "{alone_of_it}");
                proptest::prop_assert_eq!(config.pools[0].layout().survives(), written);
                proptest::prop_assert!(raised(&config).contains(&"pool-redundancy-lowered"));
            }
            (None, Ok(config)) => {
                proptest::prop_assert_eq!(config.pools[0].layout().survives(), most);
                proptest::prop_assert!(!raised(&config).contains(&"pool-redundancy-lowered"));
            }
            (_, other) => proptest::prop_assert!(false, "{alone_of_it}: {other:?}"),
        }
    }
}

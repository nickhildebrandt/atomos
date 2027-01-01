// SPDX-License-Identifier: Apache-2.0

//! The pools a file declares: disks, mount points and names.

use atomos_config::error::Error;

use crate::common::projects::{alone, on};
use crate::common::raised;
use crate::common::refusals::{each_of, expect_invalid, expect_not_built};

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
fn the_early_key_opens_the_journal_s_dataset_and_the_device_vault_s() {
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
    // Raised detail's record listens from the start, as the journal does:
    // its dataset is the early key's too (decision 0352).
    let raised = alone(
        "vault:\n  unlock: passphrase\npools:\n  - name: data\n    disks: 1\n    \
         encrypted: true\n    datasets:\n      - name: srv\n        \
         path: /srv\ndiagnostics:\n  debug: [everything]\n  expires: 2027-01-31\n",
    )
    .expect("should parse")
    .early_datasets();
    assert_eq!(&raised[..2], ["data/atomos-journal", "data/atomos-record"]);
}

#[test]
fn the_state_pool_keeps_room_for_the_journal_and_the_device_vault() {
    // Q-287: the journal's sized by the machine from the pool (decision
    // 0100: no field); the device vault's room where the machine keeps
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

#[test]
fn a_person_s_home_a_dataset_holds_is_held_and_the_dataset_at_it_is_hers() {
    // At the home, or at a directory above it: either hides the home the
    // image made. A service account has none, and a filesystem beside the
    // homes holds none. A mount never holds one: `mounts` is refused whole
    // (`tests/schema/mounts.rs`).
    let config = alone(
        "users:\n  - name: ada\n    shell: /bin/bash\n    service: false\n  - name: bea\n    \
         shell: /bin/bash\n    service: false\n  - name: cid\n    shell: /bin/bash\n    \
         service: false\n  - name: svc\n    service: true\n\
         pools:\n  - name: data\n    disks: 1\n    datasets:\n      \
         - name: bea\n        path: /home/bea\n      \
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
    // Each at its dataset's top, given at every start: none below one,
    // which the start makes only where it is not there.
    assert!(config.homes_below().is_empty());
    let given: Vec<&str> = config
        .dataset_homes()
        .iter()
        .map(|person| person.name.value.as_str())
        .collect();
    assert_eq!(given, ["ada", "bea"]);
    let datasets = config.datasets();
    let owners: Vec<(&str, &str, &str, u32)> = datasets
        .iter()
        .filter(|one| one.pool.name.value == "data" && !one.name.starts_with("atomos-"))
        .map(|one| (&*one.path, one.owner.user, one.owner.group, one.owner.mode))
        .collect();
    assert_eq!(
        owners,
        [
            ("/home/bea", "bea", "bea", 0o700),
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
         pools:\n  - name: data\n    disks: 1\n    datasets:\n      \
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
         pools:\n  - name: data\n    disks: 1\n    datasets:\n      \
         - name: srv\n        path: /srv\n",
    )
    .expect("should parse");
    assert!(none.held_homes().is_empty());
}

#[test]
fn a_person_s_home_on_an_encrypted_pool_is_refused_as_not_built_at_its_dataset_s_line() {
    // Mounted once the pool has its key, after the start's rules gave each
    // home to its person, it would stay root's: refused at the first
    // dataset that holds a home, at it or above it, until a person's data
    // is opened at their login (D-20261226-1659, roadmap M6.27). Technique:
    // decision table -- encrypted or not, the dataset the home or above
    // it or beside it. Oracle: the owner's decision, "until then the
    // combination stays refused".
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
             pools:\n  - name: data\n    disks: 1\n    encrypted: \
             {encrypted}\n    datasets:\n      - name: srv\n        path: /srv\n      \
             - name: ada\n        path: {home}\n"
        )
    };
    for home in ["/home/ada", "/home"] {
        let Err(atomos_config::error::Error::Unbuilt(refused)) = alone(&machine(true, home)) else {
            panic!("{home}: not refused as not built");
        };
        assert_eq!(
            (refused.field.as_str(), refused.location.line, refused.row),
            ("pools.datasets.path", 15, "M6.27"),
            "{home}"
        );
        assert_eq!(
            refused.part,
            "a person's data opened at that person's login, which a home on an encrypted pool needs"
        );
        for says in [home, "`encrypted: true`", "Secret Service", "root's"] {
            assert!(refused.meanwhile.contains(says), "{says}: {refused:?}");
        }
    }
    // A plain pool's dataset is mounted before the rules, which give the
    // home to its person; and an encrypted pool's beside the homes holds
    // none.
    for (encrypted, home) in [(false, "/home/ada"), (false, "/home"), (true, "/home/ad")] {
        let config = alone(&machine(encrypted, home))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(config.encrypted_home().is_none(), "{encrypted} {home}");
    }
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

#[test]
fn survives_over_one_to_eight_disks_is_judged_against_the_table() {
    // Partitions of a written `survives` (oracle: Q-509's table and the
    // storage design's §5.1, "written: below it, acknowledged"): the number
    // atomos applies by itself -- the most the table says over the media --
    // written is the standard and refused; more is refused as only below
    // the table; less is held as a weakening. The boundaries are the
    // table's numbers -- four disks the one count whose media differ below
    // eleven, where 1 is a lowering and 2 the standard -- and four disks
    // surviving one, which the table lays out as two mirrors, are refused
    // as not built at its disks, with the roadmap row that builds it
    // ([`the_table_spreads`]).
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
            } else if the_table_spreads(disks, survives) {
                let refused = expect_not_built(&source);
                assert_eq!(
                    (refused.field.as_str(), refused.location.line, refused.row),
                    ("pools.disks", 3, "M19.18"),
                    "{case}"
                );
                assert!(
                    refused.part.contains("in several top-level devices"),
                    "{case}: {}",
                    refused.part
                );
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

/// Verifies: Q-509 (the headroom, overridden only by an acknowledged
/// weakening). Technique: boundary value analysis of a written share
/// around the most any medium keeps, 10 %. Oracle: specification (Q-509:
/// 10 % on rotational disks, 5 % on flash; written only below the
/// standard, held as `pool-headroom-lowered`; the standard itself or more
/// refused, as a written `survives` is, storage design §5.1).
#[test]
fn a_written_headroom_is_held_below_the_standard_and_refused_at_it_or_above() {
    let written = |share: &str| surviving(2, None, &format!("    headroom: {share}\n"));
    for share in ["10%", "11%", "100%"] {
        let refused = expect_invalid(&written(share));
        assert_eq!(refused.field, "pools.headroom", "{share}");
        assert!(
            refused.problem.contains("only below the standard"),
            "{share}: {}",
            refused.problem
        );
        assert_eq!(refused.found, share, "{share}");
    }
    for (share, percent) in [("1%", 1_u8), ("5%", 5), ("7%", 7), ("9%", 9)] {
        let config = alone(&written(share))
            .unwrap_or_else(|error| panic!("{share}: {}", atomos_error::said(&error)));
        assert_eq!(config.pools[0].headroom(), Some(percent), "{share}");
        assert_eq!(config.pools[0].headroom_most(), percent, "{share}");
        assert!(
            raised(&config).contains(&"pool-headroom-lowered"),
            "{share}"
        );
        // The written share in place of the medium's, both media's named:
        // 7% is above flash's standard and below a rotational disk's
        // (archreview of poolhardening, finding 8).
        let said = atomos_config::warnings::of_the_configuration(&config.clone().into())
            .into_iter()
            .find(|warning| warning.id() == "pool-headroom-lowered")
            .map_or_else(String::new, |warning| warning.text);
        assert!(
            said.contains(&format!("keeps {percent}% of itself free"))
                && said.contains(
                    "in place of its medium's standard -- 10% on rotational disks, 5% on flash"
                ),
            "{share}: {said}"
        );
    }
    // Not written: the members' medium decides, and nothing is raised.
    let config = alone(&surviving(2, None, "")).expect("the standard");
    assert_eq!(config.pools[0].headroom(), None);
    assert_eq!(
        config.pools[0].headroom_most(),
        atomos_hardware::headroom::MOST
    );
    assert!(!raised(&config).contains(&"pool-headroom-lowered"));
    // A share that is none is no share at all.
    let Err(none) = alone(&written("0%")) else {
        panic!("a headroom of nothing is taken");
    };
    assert!(
        atomos_error::said(&none).contains("a whole number from 1 to 100"),
        "{}",
        atomos_error::said(&none)
    );
}

/// Verifies: the pool's role (archreview-r14 item 2: the state pool, a
/// data pool, an external pool, a hub's pool) and the `failmode` it
/// derives. Technique: decision table over `external`, `holds` and the
/// count of pools. Oracle: specification (`schema::storage::role::Role`:
/// the first role that holds of a pool, `external` first -- a disk taken
/// out decides how a pool fails, whatever it holds).
#[test]
fn a_pool_s_role_is_the_first_that_holds_of_it() {
    use atomos_config::schema::storage::role::Role;
    let roles = |source: &str| {
        let config = alone(source).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        config
            .pools
            .iter()
            .map(|pool| config.role(pool))
            .collect::<Vec<_>>()
    };
    assert_eq!(roles(&surviving(2, None, "")), [Role::State]);
    let pulled = format!(
        "vault:\n  unlock: passphrase\n{}",
        surviving(2, None, "    external: true\n    encrypted: true\n")
    );
    assert_eq!(roles(&pulled), [Role::External]);
    let two = "pools:\n  - name: data\n    disks: 2\n    holds: [state]\n    datasets:\n      \
               - name: srv\n        path: /srv\n  - name: bulk\n    disks: 2\n    datasets:\n      \
               - name: media\n        path: /srv-media\n";
    assert_eq!(roles(two), [Role::State, Role::Data]);
    assert_eq!(
        Role::ALL.map(Role::failmode),
        ["continue", "wait", "wait", "wait"]
    );
}

#[test]
fn a_lowered_pool_is_weighed_by_why_the_risk_analysis_needs_it_redundant() {
    // One finding for one cause: four disks surviving none raise the
    // lowering alone, never `pool-without-integrity` beside it; the site's
    // backups on the pool are a reason the text names (Q-454).
    let backups = |disks: u32, survives: Option<u8>| {
        alone(&format!(
            "vault:\n  unlock: passphrase\n{}",
            surviving(disks, survives, "    holds: [backups]\n")
        ))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let config = backups(4, Some(0));
    let findings = atomos_config::warnings::of_the_configuration(&config.clone().into());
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
        lowered[0].text.contains("it holds its site's backups"),
        "{}",
        lowered[0].text
    );
    assert_eq!(lowered[0].subject.as_deref(), Some("data"));
    assert!(!raised(&config).contains(&"pool-without-integrity"));
    // One disk holding the site's backups: required redundant, and said so.
    assert!(raised(&backups(1, None)).contains(&"pool-without-integrity"));
    assert!(
        !raised(&alone(&surviving(1, None, "")).expect("taken"))
            .contains(&"pool-without-integrity")
    );
}

/// Verifies: REQ-CONFIG-732. Technique: decision table -- each key of
/// `accelerate` true or false, `reads: false` the standard, an empty
/// block, a key it does not take. Oracle: the registry's not-built
/// attribute (D-20261226-1701) and the block's own terms: what a block
/// says wrong on its own terms is refused for that first, and the block
/// refused as not built after it (05-poollayouts builds it, roadmap
/// M19.18).
#[test]
fn accelerate_is_refused_as_not_built_after_what_it_says_wrong() {
    for (block, own) in [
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
        let error = alone(&source).expect_err(block);
        let each = each_of(&error);
        let Some(Error::Unbuilt(refused)) = each.last() else {
            panic!("{block}: {}", atomos_error::said(&error));
        };
        assert_eq!(
            (
                refused.field.as_str(),
                refused.location.line,
                refused.location.column,
                refused.row
            ),
            ("pools.accelerate", 4, 5, "M19.18"),
            "{block}"
        );
        match (own, each.as_slice()) {
            (None, [_]) => {}
            (Some(problem), [Error::Invalid(invalid), _]) => {
                assert_eq!(invalid.field, "pools.accelerate", "{block}");
                assert!(
                    invalid.problem.contains(problem),
                    "{block}: {}",
                    invalid.problem
                );
            }
            _ => panic!("{block}: {}", atomos_error::said(&error)),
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

/// Verifies: REQ-CONFIG-732. Technique: equivalence partitioning -- each
/// of the five words of `holds`, the general case `files`, a `zfs` block
/// whose value holds and one ZFS would lose a write by. Oracle: the
/// registry's not-built attribute (04-poolproperties builds them, roadmap
/// M19.20): each refused at its own line, after what it writes wrong on
/// its own terms.
#[test]
fn a_dataset_s_workload_and_properties_are_refused_until_they_are_built() {
    for word in ["media", "archive", "database", "vm", "logs", "files"] {
        let error = alone(&surviving(
            2,
            None,
            &format!(
                "    datasets:\n      - name: one\n        path: /srv/one\n        holds: {word}\n"
            ),
        ))
        .expect_err(word);
        let each = each_of(&error);
        let Some(Error::Unbuilt(refused)) = each.last() else {
            panic!("{word}: {}", atomos_error::said(&error));
        };
        assert_eq!(
            (refused.field.as_str(), refused.location.line, refused.row),
            ("pools.datasets.holds", 7, "M19.20"),
            "{word}"
        );
        // Files of every kind are the general case: absence says it,
        // and the word is no word of it, refused by the reader first.
        if word == "files" {
            assert!(
                matches!(each.as_slice(), [Error::Parse { .. }, _]),
                "{}",
                atomos_error::said(&error)
            );
        } else {
            assert_eq!(each.len(), 1, "{}", atomos_error::said(&error));
        }
    }
    let zfs = |properties: &str| {
        alone(&surviving(
            2,
            None,
            &format!(
                "    datasets:\n      - name: one\n        path: /srv/one\n        zfs:\n          \
                 {properties}\n"
            ),
        ))
        .expect_err(properties)
    };
    let tuned = expect_not_built(&surviving(
        2,
        None,
        "    datasets:\n      - name: one\n        path: /srv/one\n        zfs:\n          \
         recordsize: 1MiB\n",
    ));
    assert_eq!(
        (tuned.field.as_str(), tuned.location.line, tuned.row),
        ("pools.datasets.zfs", 7, "M19.20")
    );
    // A value ZFS would lose a write by is refused for that first.
    let lossy = zfs("sync: disabled");
    assert!(
        matches!(each_of(&lossy).as_slice(), [Error::Invalid(invalid), Error::Unbuilt(_)]
            if invalid.field == "pools.datasets.zfs.sync"),
        "{}",
        atomos_error::said(&lossy)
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

/// Whether the decision table lays a pool of `disks` that survives
/// `survives` -- no more than [`the_table_s_most`] -- out in several
/// top-level devices on some medium (zfs-tuning §4.1, Q-509): two mirrors
/// of four solid-state disks, vdevs of a width from nine solid-state disks
/// and twelve rotational ones, dRAID from 48 -- what nothing creates yet,
/// and `validate` refuses. A stripe, surviving none, never: written from
/// the table and not from the code.
fn the_table_spreads(disks: u32, survives: u8) -> bool {
    survives > 0
        && match disks {
            4 => survives == 1,
            // Eleven rotational disks are one RAIDZ3, which survives three.
            11 => survives <= 2,
            9 | 10 | 12.. => true,
            _ => false,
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
        // One refusal, or several said at once (`Error::Refusals`): each at
        // its line with its reason.
        let read = alone(&source);
        let refusals: Vec<&atomos_config::error::Error> = match &read {
            Ok(_) => Vec::new(),
            Err(atomos_config::error::Error::Refusals(every)) => every.iter().collect(),
            Err(one) => vec![one],
        };
        for refusal in refusals {
            match refusal {
                atomos_config::error::Error::Invalid(invalid) => {
                    proptest::prop_assert!(invalid.location.line > 0, "{source}");
                    proptest::prop_assert!(!invalid.problem.is_empty());
                }
                atomos_config::error::Error::Parse { location, .. } => {
                    proptest::prop_assert!(location.is_some_and(|at| at.line > 0), "{source}");
                }
                atomos_config::error::Error::Unbuilt(refused) => {
                    proptest::prop_assert!(refused.location.line > 0, "{source}");
                    proptest::prop_assert!(!refused.row.is_empty());
                }
                other => proptest::prop_assert!(false, "{source}: {}", atomos_error::said(other)),
            }
        }
        // The pool alone, its `survives` held to the table: at or above
        // the most it says refused at its line, below it held as a
        // lowering, absent the most it says -- and where the table lays
        // what it survives out in several devices, refused at its disks as
        // not built.
        let most = the_table_s_most(disks);
        let alone_of_it = surviving(disks, survives, "");
        let spreads = the_table_spreads(disks, survives.unwrap_or(most).min(most));
        match (survives, alone(&alone_of_it)) {
            (Some(written), Err(atomos_config::error::Error::Invalid(invalid)))
                if invalid.field == "pools.survives" =>
            {
                proptest::prop_assert!(written >= most, "{alone_of_it}: {}", invalid.problem);
                proptest::prop_assert_eq!(invalid.location.line, 4);
            }
            (_, Err(atomos_config::error::Error::Unbuilt(refused))) => {
                proptest::prop_assert!(spreads, "{alone_of_it}: {}", refused.part);
                proptest::prop_assert_eq!(refused.field.as_str(), "pools.disks");
                proptest::prop_assert_eq!(refused.location.line, 3);
            }
            (Some(written), Ok(config)) => {
                proptest::prop_assert!(written < most && !spreads, "{alone_of_it}");
                proptest::prop_assert_eq!(config.pools[0].layout().survives(), written);
                proptest::prop_assert!(raised(&config).contains(&"pool-redundancy-lowered"));
            }
            (None, Ok(config)) => {
                proptest::prop_assert!(!spreads, "{alone_of_it}");
                proptest::prop_assert_eq!(config.pools[0].layout().survives(), most);
                proptest::prop_assert!(!raised(&config).contains(&"pool-redundancy-lowered"));
            }
            (_, other) => proptest::prop_assert!(false, "{alone_of_it}: {other:?}"),
        }
    }
}

#[test]
fn a_dataset_s_mount_point_is_one_a_unit_can_say() {
    for path in ["\"/srv/50%\"", "\"/srv/a\\\\\""] {
        let body = format!(
            "pools:\n  - name: data\n    disks: 1\n    \
             datasets:\n      - name: srv\n        path: {path}\n"
        );
        let refused = expect_invalid(&body);
        assert!(
            refused.problem.contains("cannot say"),
            "{body}: {}",
            refused.problem
        );
        assert_eq!(refused.field, "pools.datasets.path", "{body}");
    }
}

#[test]
fn a_dataset_s_mount_point_is_short_enough_to_name_its_unit_after() {
    // A unit is named after its path, every hyphen four characters of the 255
    // a file's name may have: 124 characters of path are a 279-character name,
    // which the build could not write.
    let deep = format!("/srv{}", "/a-b-c-d-e-f".repeat(10));
    let dataset_at = |path: &str| {
        format!(
            "pools:\n  - name: data\n    disks: 1\n    \
             datasets:\n      - name: srv\n        path: {path}\n"
        )
    };
    let refused = expect_invalid(&dataset_at(&deep));
    assert_eq!(refused.field, "pools.datasets.path");
    assert!(
        refused.problem.contains("too long to name its unit after"),
        "{}",
        refused.problem
    );
    // And one that fits is a mount point like any other.
    let fits = format!("/srv{}", "/a-b-c".repeat(5));
    alone(&dataset_at(&fits)).expect("a dataset whose unit can be named");
}

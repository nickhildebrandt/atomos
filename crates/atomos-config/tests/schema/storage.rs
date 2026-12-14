// SPDX-License-Identifier: Apache-2.0

//! The pools a file declares: disks, mount points and names.

use super::{expect_invalid_body, with_preamble};

#[test]
fn a_pool_has_one_disk_at_least_and_not_more_than_a_machine_has() {
    let pool = |disks: u32| {
        expect_invalid_body(&format!(
            "storage:\n  pools:\n    - name: data\n      disks: {disks}\n      \
             mirrored: false\n"
        ))
    };
    assert_eq!(pool(0).problem, "a pool with no disks");
    assert_eq!(pool(65).problem, "more disks than a machine plausibly has");
}

#[test]
fn a_pool_needs_at_least_one_disk_and_not_absurdly_many() {
    for (disks, why) in [(0, "none"), (65, "more than a machine has")] {
        let invalid = expect_invalid_body(&format!(
            "storage:\n  pools:\n    - name: data\n      disks: {disks}\n      subvolumes:\n        - name: srv\n          path: /srv\n"
        ));
        assert_eq!(invalid.field, "storage.pools.disks", "for {disks} ({why})");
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
        let invalid = expect_invalid_body(&format!(
            "storage:\n  pools:\n    - name: data\n      disks: 2\n      subvolumes:\n        - name: srv\n          path: {bad:?}\n"
        ));
        assert_eq!(
            invalid.field, "storage.pools.subvolumes.path",
            "for {bad:?}"
        );
    }
}

#[test]
fn pool_and_subvolume_names_must_be_identifiers() {
    let invalid = expect_invalid_body(
        "storage:\n  pools:\n    - name: Data\n      disks: 2\n      subvolumes:\n        - name: srv\n          path: /srv\n",
    );
    assert_eq!(invalid.field, "storage.pools.name");

    let invalid = expect_invalid_body(
        "storage:\n  pools:\n    - name: data\n      disks: 2\n      subvolumes:\n        - name: Srv\n          path: /srv\n",
    );
    assert_eq!(invalid.field, "storage.pools.subvolumes.name");
}

#[test]
fn a_pool_s_name_is_short_enough_to_name_its_disks_partitions() {
    // Q-370: each member's partition is named `<pool>:<n>`, and a GPT entry
    // holds 36 characters -- so a pool's name is 32 at most.
    let pool = |name: &str| {
        format!(
            "storage:\n  pools:\n    - name: {name}\n      disks: 2\n      subvolumes:\n        \
             - name: srv\n          path: /srv\n"
        )
    };
    let longest = "p".repeat(32);
    let read = atomos_config::read("test.yaml", &with_preamble(&pool(&longest)));
    assert!(read.is_ok(), "{:?}", read.err());
    let invalid = expect_invalid_body(&pool(&format!("{longest}q")));
    assert_eq!(invalid.field, "storage.pools.name");
    assert!(
        invalid.remedy.contains("36 characters"),
        "{}",
        invalid.remedy
    );
}

#[test]
fn enforce_integrity_is_read_as_the_former_spelling_of_mirrored() {
    // Q-337: what a pool was asked for is a second copy of every block, and
    // the field says so; `enforce_integrity` is read as `mirrored`.
    let pool = |field: &str| {
        with_preamble(&format!(
            "storage:\n  pools:\n    - name: data\n      disks: 1\n      {field}: false\n      \
             subvolumes:\n        - name: srv\n          path: /srv\n"
        ))
    };
    let config =
        atomos_config::read("test.yaml", &pool("enforce_integrity")).expect("the former spelling");
    let read = &config.storage.as_ref().expect("storage").pools[0];
    assert!(read.enforce_integrity.is_none(), "read, and taken out");
    assert_eq!(
        (read.mirrored.value, read.mirrored.defined.line()),
        (false, 6)
    );
    assert_eq!(
        config
            .translated
            .iter()
            .map(|translated| (translated.field, translated.read_as.as_str()))
            .collect::<Vec<_>>(),
        [("storage.pools.enforce_integrity", "mirrored: false")]
    );
    let config = atomos_config::read("test.yaml", &pool("mirrored")).expect("the spelling");
    assert_eq!(config.translated, []);
    let both = with_preamble(
        "storage:\n  pools:\n    - name: data\n      disks: 1\n      enforce_integrity: false\n      \
         mirrored: false\n",
    );
    assert!(matches!(
        atomos_config::read("test.yaml", &both),
        Err(atomos_config::error::Error::Contradiction(_))
    ));
}

#[test]
fn the_early_key_opens_the_journal_s_dataset_and_the_runtime_vault_s_where_there_is_one() {
    // Q-399: the datasets of an encrypted first pool needed before the
    // vault is open, as ZFS names them.
    let early = |unlock: &str, encrypted: bool| {
        super::read(
            "t.yaml",
            &with_preamble(&format!(
                "{vault}storage:\n  pools:\n    - name: data\n      \
                 disks: 1\n      mirrored: false\n      encrypted: {encrypted}\n      \
                 subvolumes:\n        - name: srv\n          path: /srv\n",
                // A vault nothing reads is refused.
                vault = if encrypted {
                    format!("vault:\n  unlock: {unlock}\n")
                } else {
                    String::new()
                },
            )),
        )
        .expect("should parse")
        .early_datasets()
    };
    assert_eq!(
        early("passphrase", true),
        ["data/atomos-journal", "data/atomos-keyring"]
    );
    // A vault the TPM opens keeps no runtime vault the image knows of.
    assert_eq!(early("tpm", true), ["data/atomos-journal"]);
    // A plain first pool has no early key.
    assert_eq!(early("passphrase", false), Vec::<String>::new());
}

#[test]
fn the_first_pool_keeps_room_for_the_journal_and_the_runtime_vault() {
    // Q-287: the journal's what journal.size says, or sized by the machine;
    // the runtime vault's 64 MiB where the machine keeps one.
    let reserved = |source: &str| {
        super::read("t.yaml", &with_preamble(source))
            .expect("should parse")
            .reserved()
    };
    let pool = "storage:\n  pools:\n    - name: data\n      disks: 1\n      mirrored: false\n      \
                subvolumes:\n        - name: srv\n          path: /srv\n";
    assert_eq!(reserved(pool), [("data/atomos-journal".to_owned(), None)]);
    assert_eq!(
        reserved(&format!(
            "journal:\n  size: 1GiB\nvault:\n  unlock: passphrase\n{}",
            pool.replace(
                "mirrored: false\n",
                "mirrored: false\n      encrypted: true\n"
            )
        )),
        [
            ("data/atomos-journal".to_owned(), Some(1 << 30)),
            (
                "data/atomos-keyring".to_owned(),
                Some(atomos_config::schema::storage::KEYRING_RESERVATION)
            ),
        ]
    );
    assert_eq!(reserved(""), Vec::new());
}

#[test]
fn a_pool_s_members_are_on_the_machine_s_own_disks_unless_it_says_external() {
    // Q-370: the signed image carries whether a pool may be on a disk
    // anybody can take out -- off unless written, read with its line, and
    // nothing else than true or false.
    let pool = |more: &str| {
        with_preamble(&format!(
            "storage:\n  pools:\n    - name: data\n      disks: 2\n{more}      subvolumes:\n        \
             - name: srv\n          path: /srv\n"
        ))
    };
    let read = |source: &str| {
        let config = super::read("t.yaml", source)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let pool = &config.storage.as_ref().expect("storage").pools[0];
        (
            pool.is_external(),
            pool.external
                .as_ref()
                .map(|external| (external.value, external.defined.line())),
        )
    };
    assert_eq!(read(&pool("")), (false, None));
    assert_eq!(
        read(&pool("      external: true\n")),
        (true, Some((true, 6)))
    );
    assert_eq!(
        read(&pool("      external: false\n")),
        (false, Some((false, 6)))
    );
    assert!(matches!(
        super::read("t.yaml", &pool("      external: usb\n")),
        Err(atomos_config::error::Error::Parse { .. })
    ));
}

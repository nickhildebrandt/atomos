// SPDX-License-Identifier: Apache-2.0

//! The pools a file declares, on ZFS (decision 0054): imported, their
//! integrity, health and encryption, their datasets mounted -- and what a
//! machine with a pool is beside them: its host ID, its ARC, and `zed`.

use atomos_config::expectations::{Breaker, Check, Expectation, PathKind, Stopped, derive};
use atomos_config::schema::storage::RECORD;
use atomos_test_world::answer::Outcome;
use indoc::indoc;

use super::common::claims::{claim, claims, claims_on};
use super::{built, check_of, decides, decides_reading, inside};

/// One pool of two disks, a mirror by the table, with one dataset.
const MIRRORED: &str = indoc! {"
    pools:
      - name: data
        disks: 2
        datasets:
          - name: srv
            path: /srv
"};

#[test]
fn integrity_is_claimed_as_the_layout_that_survives_what_the_pool_does() {
    // Equivalence classes of the layout (Q-509's table): a mirror of every
    // member, read by its `numchildren` -- a mirror of two and a spare is
    // no three-way mirror -- a RAIDZ by its members and parity, and a pool that
    // survives nothing has nothing of the kind to claim.
    let integrity = |source: &str| {
        let claims = claims(source);
        claims
            .iter()
            .find(|claim| claim.id == "storage:integrity/data")
            .map(|claim| (claim.origin.line(), claim.check.clone()))
    };
    let asked = |property: &str, vdev: &str, needle: &str| Check::CommandOutputContains {
        argv: [
            "zpool",
            "get",
            "-H",
            "-o",
            "property,value",
            property,
            "data",
            vdev,
        ]
        .map(str::to_owned)
        .to_vec(),
        needle: needle.to_owned(),
    };
    assert_eq!(
        integrity(MIRRORED),
        Some((None, asked("numchildren", "mirror-0", "numchildren\t2")))
    );
    let three = MIRRORED.replace("disks: 2", "disks: 3");
    assert_eq!(
        integrity(&three),
        Some((None, asked("numchildren", "mirror-0", "numchildren\t3")))
    );
    let four = MIRRORED.replace("disks: 2", "disks: 4");
    assert_eq!(
        integrity(&four),
        Some((
            None,
            asked(
                "numchildren,parity",
                "raidz2-0",
                "numchildren\t4\nparity\t2"
            )
        ))
    );
    // Written, the claim points at the line that says it.
    let lowered = MIRRORED.replace("disks: 2\n", "disks: 5\n    survives: 1\n")
        + "acknowledge:\n  - warning: pool-redundancy-lowered\n    subject: data\n    \
           because: room before redundancy here\n";
    assert_eq!(
        integrity(&lowered),
        Some((
            Some(4),
            asked(
                "numchildren,parity",
                "raidz1-0",
                "numchildren\t5\nparity\t1"
            )
        ))
    );
    assert_eq!(integrity(&MIRRORED.replace("disks: 2", "disks: 1")), None);
    // What `zpool get -H` prints of a RAIDZ2 of four holds the claim; of
    // one created a member short, or of a single parity, it does not.
    let Some((_, Check::CommandOutputContains { needle, .. })) = integrity(&four) else {
        panic!("a claim of the pool's output");
    };
    assert!("numchildren\t4\nparity\t2\n".contains(&needle));
    assert!(!"numchildren\t3\nparity\t2\n".contains(&needle));
    assert!(!"numchildren\t4\nparity\t1\n".contains(&needle));
    let claims = claims(MIRRORED);
    assert!(matches!(
        claim(&claims, "storage:integrity/data").breaker,
        Breaker::Unbreakable(..)
    ));
}

#[test]
fn every_pool_is_claimed_aligned_to_its_disks_physical_blocks() {
    // The coordinator's ruling of 2026-12-24 (zfsjoincover's review,
    // finding 5): each pool's block shift against the largest physical
    // block of its leaves' disks, 4 KiB at the least, read from OpenZFS's
    // own vdev property of each top-level device -- a stripe, a mirror and a
    // RAIDZ alike -- at least one leaf read; broken by a block of 64 KiB
    // bound over what sysfs says of its first leaf's disk, the pool not
    // touched, and mended by taking it away.
    for source in [
        MIRRORED.replace("disks: 2", "disks: 1"),
        MIRRORED.to_owned(),
        MIRRORED.replace("disks: 2", "disks: 4"),
    ] {
        let claims = claims(&source);
        let aligned = claim(&claims, "storage:aligned/data");
        let Breaker::Commands { breaks, mends, .. } = &aligned.breaker else {
            panic!("a breaker of its own: {:?}", aligned.breaker);
        };
        for asked in [
            "zpool list -H -v -P -o name 'data'",
            "head -n 1",
            "block=$block/..;",
            "printf '65536\\n' > /run/atomos-broken-physical",
            "mount --bind /run/atomos-broken-physical \"$physical\"",
        ] {
            assert!(breaks.contains(asked), "{asked}: {breaks}");
        }
        assert_eq!(
            mends,
            "umount \"$(cat /run/atomos-broken-physical-at)\" && \
             rm /run/atomos-broken-physical /run/atomos-broken-physical-at"
        );
        let Check::CommandSucceeds { argv } = &aligned.check else {
            panic!("a yes or no: {:?}", aligned.check);
        };
        for asked in [
            "need=4096; leaves=0;",
            "[ \"$leaves\" -gt 0 ] || exit 1;",
            // As far as OpenZFS's `ASHIFT_MAX` alone, as the creating act
            // makes it: a disk that says a larger block is held to 64 KiB.
            "[ \"$need\" -le 65536 ] || need=65536;",
            "zpool list -H -v -P -o name 'data'",
            "/queue/physical_block_size",
            "zpool get -H -p -o name,value ashift 'data' all-vdevs",
            "zpool list -v -o name 'data'",
            "case \"$tops\" in *\" $vdev \"*)",
            "[ $((1 << shift)) -ge \"$need\" ]",
            "[ \"$checked\" -gt 0 ]",
        ] {
            assert!(argv[2].contains(asked), "{asked}: {argv:?}");
        }
    }
}

#[test]
fn a_pool_s_members_are_claimed_on_the_disks_its_configuration_allows() {
    // Q-370: atomos-pools asked as the import asks it, with the pool's
    // `external` -- the pool kept answered, a refusal or anything else not.
    let decided = |source: &str, word: &str, answer: &str| {
        let claims = claims(source);
        let carried = claim(&claims, "storage:carried/data");
        let Check::CommandSucceeds { argv } = inside(&carried.check) else {
            panic!("a yes or no: {:?}", carried.check);
        };
        let asked = format!(
            "{} recorded 'data' {word})",
            atomos_config::schema::storage::CHECKER
        );
        assert!(argv[2].contains(&asked), "{argv:?}");
        assert!(matches!(carried.breaker, Breaker::Unbreakable(..)));
        let stood_in = Check::CommandSucceeds {
            argv: vec![
                argv[0].clone(),
                argv[1].clone(),
                argv[2].replace(atomos_config::schema::storage::CHECKER, "atomos-pools"),
            ],
        };
        (
            carried.origin.line(),
            decides(&stood_in, "atomos-pools", answer),
        )
    };
    assert_eq!(decided(MIRRORED, "internal", "recorded 17"), (None, true));
    assert_eq!(
        decided(MIRRORED, "internal", "create /dev/sda1"),
        (None, false)
    );
    assert_eq!(decided(MIRRORED, "internal", ""), (None, false));
    let external = MIRRORED.replace("disks: 2\n", "disks: 2\n    external: true\n");
    assert_eq!(
        decided(&external, "external", "recorded 17"),
        (Some(4), true)
    );
    assert_eq!(decided(&external, "external", "made 17"), (Some(4), false));
}

#[test]
fn a_pool_is_claimed_imported_and_never_broken_by_exporting_it() {
    let claims = claims(MIRRORED);
    let imported = claim(&claims, "storage:imported/data");
    // Imported, by the GUID the machine keeps for it (Q-370): its record
    // stood in for by a file of the test's own.
    let Check::CommandSucceeds { argv } = inside(&imported.check) else {
        panic!("a yes or no: {:?}", imported.check);
    };
    assert!(argv[2].contains(RECORD), "{argv:?}");
    let directory = tempfile::tempdir().expect("a directory");
    let record = directory.path().join("pools.id");
    std::fs::write(&record, "other 18\ndata 17\n").expect("written");
    let held = Check::CommandSucceeds {
        argv: vec![
            argv[0].clone(),
            argv[1].clone(),
            argv[2].replace(RECORD, &record.display().to_string()),
        ],
    };
    assert!(decides(&held, "zpool", "17"));
    // Another GUID -- another pool of its name -- or none: not imported.
    assert!(!decides(&held, "zpool", "18"));
    assert!(!decides(&held, "zpool", "1"));
    assert!(!decides(&held, "zpool", ""));
    // Without the record, nothing is.
    assert!(!decides(inside(&imported.check), "zpool", "17"));
    assert!(matches!(imported.breaker, Breaker::Unbreakable(..)));
    assert_eq!(imported.origin.field(), "pools.name");
}

/// Verifies: REQ-ZFS-19. Technique: partition. Oracle: specification.
#[test]
fn a_pool_s_health_is_claimed_its_timers_and_each_run_once() {
    // Each timer active, broken by stopping it; each service run to its end
    // where the pool is imported -- the scrub's and the trim's broken by a
    // drop-in that makes them fail, the check of the devices' health only by
    // a failing device, and the room only by filling the pool.
    let expectations = claims(MIRRORED);
    let active = |what: &str| Check::unit_active(&format!("atomos-{what}-data.timer"));
    let runs = |what: &str| Check::PoolServiceRuns {
        pool: "data".to_owned(),
        service: format!("atomos-{what}-data.service"),
    };
    for (id, check) in [
        ("storage:scrubbed_monthly/data", active("scrub")),
        ("storage:scrubs/data", runs("scrub")),
        ("storage:trimmed_weekly/data", active("trim")),
        ("storage:trims/data", runs("trim")),
        ("storage:errors_watched/data", active("device-errors")),
        ("storage:device_errors/data", runs("device-errors")),
        ("storage:room_watched/data", active("pool-room")),
        ("storage:room/data", runs("pool-room")),
    ] {
        assert_eq!(inside(&check_of(&expectations, id)), &check, "{id}");
        let claim = claim(&expectations, id);
        assert_eq!(claim.origin.field(), "pools.name", "{id}");
        match (id, &claim.breaker) {
            // Shown failing on a machine of its own: a mirror started with a
            // member absent.
            (
                "storage:device_errors/data",
                Breaker::Unbreakable(atomos_config::expectations::Why::Elsewhere, why),
            ) => assert!(why.contains("shown failing on a machine"), "{id}: {why}"),
            // Shown failing by the disk disturbance, which fills the pool
            // and starts its watch while it is full (Q-265, Q-296).
            (
                "storage:room/data",
                Breaker::Unbreakable(atomos_config::expectations::Why::Elsewhere, why),
            ) => assert!(
                why.contains("shown failing by the disk disturbance")
                    && why.contains("starts its watch while it is full"),
                "{id}: {why}"
            ),
            (
                "storage:scrubs/data" | "storage:trims/data",
                Breaker::Commands {
                    breaks,
                    outcome: Outcome::Otherwise,
                    ..
                },
            ) => {
                assert!(breaks.contains("ExecStart=/bin/false"), "{breaks}");
            }
            // A timer stopped, held stopped while it is asked, and started
            // again.
            (_, Breaker::Stopped(stopped)) => {
                let [timer] = &stopped.units[..] else {
                    panic!("{id}: {stopped:?}");
                };
                assert!(
                    timer.starts_with("atomos-") && timer.ends_with("-data.timer"),
                    "{id}: {timer}"
                );
                assert_eq!(
                    stopped,
                    &Stopped::units([timer.as_str()], Outcome::Otherwise),
                    "{id}"
                );
            }
            (_, breaker) => panic!("{id}: {breaker:?}"),
        }
    }
    // No balance: ZFS has no chunks to rewrite.
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id.contains("balance")),
    );
}

/// Two pools: the first, plain, with the journal on it; the second
/// encrypted or not, with a dataset of its own.
fn two_pools(encrypted: bool) -> String {
    // The vault the key is derived from, where there is a key: and a
    // vault nothing reads is refused.
    let vault = if encrypted {
        "vault:\n  unlock: passphrase\n"
    } else {
        "# A plain pool needs\n# no vault.\n"
    };
    format!(
        "{vault}pools:\n  - name: data\n    \
         disks: 1\n    datasets:\n      - name: srv\n        \
         path: /srv\n  - name: safe\n    disks: 1\n    \
         encrypted: {encrypted}\n    datasets:\n      - name: papers\n        path: \
         /var/papers\n"
    )
}

#[test]
fn encryption_is_claimed_in_both_directions() {
    // Each dataset atomos mounts from the pool asked about itself: on, the
    // cipher, its key loaded, and a key rather than a passphrase; off, none.
    let on = claims(&two_pools(true));
    let encrypted = inside(&claim(&on, "storage:encrypted/safe").check).clone();
    assert!(decides(&encrypted, "zfs", "aes-256-gcm\navailable\nraw"));
    for not in [
        "aes-256-gcm\nunavailable\nraw",
        "aes-256-gcm\navailable\npassphrase",
        "aes-128-gcm\navailable\nraw",
        "off\n-\nnone",
    ] {
        assert!(!decides(&encrypted, "zfs", not), "{not:?}");
    }
    let off = claims(&two_pools(false));
    let plain = inside(&claim(&off, "storage:encrypted/safe").check).clone();
    assert!(decides(&plain, "zfs", "off"));
    assert!(!decides(&plain, "zfs", "aes-256-gcm"));
    assert_eq!(
        claim(&off, "storage:encrypted/safe").origin.line(),
        Some(11),
        "written on line 11"
    );
    // The first pool is not encrypted, and the journal on it is asked so.
    let journal = inside(&claim(&on, "storage:encrypted/data").check).clone();
    assert!(decides(&journal, "zfs", "off"));
}

#[test]
fn an_encrypted_pool_s_key_is_claimed_written_nowhere() {
    let on = claims(&two_pools(true));
    let key = claim(&on, "storage:key_not_on_disk/safe");
    let Check::CommandSucceeds { argv } = inside(&key.check) else {
        panic!("{:?}", key.check);
    };
    // Where ZFS looks for it: asked for, never a file.
    assert!(argv[2].contains("keylocation"), "{argv:?}");
    assert!(decides(inside(&key.check), "zfs", "prompt"));
    assert!(!decides(
        inside(&key.check),
        "zfs",
        "file:///etc/zfs/safe.key"
    ));
    // And not kept by the unit that loaded it.
    assert!(
        argv[2].ends_with("[ ! -e '/run/credentials/atomos-pool-key-safe.service' ]"),
        "{argv:?}"
    );
    let (breaks, mends, outcome) = crate::common::claims::commands(&key.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert!(breaks.contains("keylocation=file://"), "{breaks}");
    assert_eq!(mends, "zfs set keylocation=prompt 'safe/papers'");
    // A plain pool has no key, and no claim about one.
    let off = claims(&two_pools(false));
    assert!(
        !off.iter()
            .any(|expectation| expectation.id.starts_with("storage:key_not_on_disk"))
    );
}

#[test]
fn a_dataset_claims_both_its_filesystem_and_its_identity() {
    let expectations = claims(indoc! {"
        pools:
          - name: data
            disks: 2
            datasets:
              - name: srv
                path: /srv
    "});
    // Of the filesystem seen there, mounted last: one laid over the dataset
    // hides it. Its whole name: `data/srv` is not `data/srv_old`.
    let mounted = inside(&check_of(&expectations, "storage:mounted/srv")).clone();
    assert!(decides(&mounted, "findmnt", "zfs"));
    assert!(!decides(&mounted, "findmnt", "btrfs"));
    let dataset = inside(&check_of(&expectations, "storage:dataset/srv")).clone();
    assert!(decides(&dataset, "findmnt", "data/srv"));
    assert!(!decides(&dataset, "findmnt", "data/srv_old"));
    let Check::CommandSucceeds { argv } = &dataset else {
        panic!("{dataset:?}");
    };
    assert!(
        argv[2].contains("findmnt --noheadings --output SOURCE --mountpoint '/srv' | tail -n 1"),
        "{argv:?}"
    );
}

#[test]
fn the_declared_disk_count_is_claimed() {
    let expectations = claims(&MIRRORED.replace("disks: 2", "disks: 4"));
    let disks = claim(&expectations, "storage:disks/data");
    // At least four, as a number: the pool needs four and may be given more.
    let four = "data\n  mirror-0\n    /dev/sda1\n    /dev/sdb1\n  mirror-1\n    /dev/sdc1\n    \
                /dev/sdd1";
    assert!(decides(inside(&disks.check), "zpool", four));
    assert!(decides(
        inside(&disks.check),
        "zpool",
        &format!("{four}\n    /dev/sde1")
    ));
    assert!(!decides(
        inside(&disks.check),
        "zpool",
        "data\n  mirror-0\n    /dev/sda1\n    /dev/sdb1"
    ));
    assert_eq!(disks.origin.field(), "pools.disks");
}

#[test]
fn the_machine_s_host_id_arc_and_zed_are_claimed_once() {
    let pooled = claims(&two_pools(true));
    for id in [
        "storage:hostid",
        "storage:arc",
        "storage:zed_said",
        "storage:zed_runtime",
    ] {
        assert_eq!(
            pooled.iter().filter(|claim| claim.id == id).count(),
            1,
            "{id}"
        );
    }
    // The host ID is the machine ID's last group of eight digits that is
    // not all noughts, as the C library reads it -- `%08x` -- and as
    // OpenZFS's module says it, `%lx`, without leading noughts: the claim
    // run by `sh` over a machine ID, a `hostid` that says the one, and a
    // file of the module's answer, each of the test's own. A partition of
    // the IDs: the last group taken, one of noughts passed over, and groups
    // with leading noughts.
    let hostid = claim(&pooled, "storage:hostid");
    for (id, group, held) in [
        ("4f1c2a9be07d4c56a1b2c3d4e5f60718", "e5f60718", "e5f60718"),
        ("4f1c2a9be07d4c56a1b2c3d400000000", "a1b2c3d4", "a1b2c3d4"),
        ("4f1c2a9be07d4c56a1b2c3d40000a0b1", "0000a0b1", "a0b1"),
        ("00000001000000000000000000000000", "00000001", "1"),
    ] {
        assert!(said_alike(&hostid.check, id, (group, held)), "{id}");
        // Another host ID in either, the module's written with its leading
        // noughts, and none.
        for other in [
            ("e5f60719", held),
            (group, "e5f60719"),
            ("", held),
            (group, "0"),
        ] {
            assert!(!said_alike(&hostid.check, id, other), "{id} {other:?}");
        }
        if group != held {
            assert!(!said_alike(&hostid.check, id, (group, group)), "{id}");
        }
    }
    assert!(matches!(
        &hostid.breaker,
        Breaker::Commands { breaks, mends, outcome: Outcome::Otherwise }
            if breaks.contains("/etc/hostid") && mends.contains("/etc/hostid")
    ));
    // The ARC's share as the cache took it, read from its own statistics:
    // the file cache's share, which the daemon works out as the ARC's unit
    // works it out at every start; broken by a most a page above it, which
    // OpenZFS takes, and
    // mended by the one derived.
    let arc = claim(&pooled, "storage:arc");
    assert_eq!(arc.check, Check::ArcLimits { share: 50 });
    let (breaks, mends, outcome) = crate::common::claims::commands(&arc.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    let wanted = "$(( $(sed -n 's/^MemTotal: *\\([0-9]*\\) kB$/\\1/p' /proc/meminfo) * 1024 * \
                  50 / 100 ))";
    assert_eq!(
        breaks,
        &format!("echo $(( {wanted} + 4096 )) > /sys/module/zfs/parameters/zfs_arc_max")
    );
    assert_eq!(
        mends,
        &format!("echo {wanted} > /sys/module/zfs/parameters/zfs_arc_max")
    );
    let Check::CommandOutputContains { argv, needle } = &claim(&pooled, "storage:zed_said").check
    else {
        panic!("what zed said");
    };
    assert!(argv.contains(&"--identifier=zed".to_owned()), "{argv:?}");
    assert_eq!(needle, "ZFS Event Daemon");
    // Its process ID and its state where the build placed them, in the
    // runtime directory its unit has systemd make: the file's first line
    // names the process systemd started as the unit's main one, which
    // systemd says over D-Bus, and the state file is beside it.
    let runtime = claim(&pooled, "storage:zed_runtime");
    let Check::CommandSucceeds { argv } = &runtime.check else {
        panic!("a yes or no");
    };
    assert_eq!(
        argv,
        &[
            "sh",
            "-c",
            "main=$(systemctl show --property=MainPID --value zfs-zed.service) && \
             [ \"$main\" -gt 0 ] && read -r named < /run/zfs-zed/zed.pid && \
             [ \"$named\" = \"$main\" ] && [ -f /run/zfs-zed/zed.state ]",
        ]
    );
    assert_eq!(
        runtime.breaker,
        Breaker::Commands {
            breaks: "printf '1\\n' > /run/zfs-zed/zed.pid".to_owned(),
            mends: "systemctl show --property=MainPID --value zfs-zed.service > \
                    /run/zfs-zed/zed.pid"
                .to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    // And zed confined, and running, as every daemon of a package's is.
    for id in [
        "hardening:confined/zfs-zed.service",
        "hardening:running/zfs-zed.service",
    ] {
        claim(&pooled, id);
    }
    // A machine without a pool has none of it.
    let none = claims("");
    assert!(
        !none
            .iter()
            .any(|claim| claim.id.starts_with("storage:") || claim.id.contains("zfs-zed"))
    );
}

/// Verifies: REQ-STORAGE-122. Technique: partition. Oracle: specification.
#[test]
fn block_cloning_off_is_claimed_once_by_a_copy_on_a_pool_that_can_clone() {
    // The owner, 2026-12-24 14:24 (Q-510, as amended): block cloning off
    // until OpenZFS mends its issue 19739, on every machine with a pool.
    let pooled = claims(&two_pools(true));
    assert_eq!(
        pooled
            .iter()
            .filter(|claim| claim.id == "storage:block_cloning_off")
            .count(),
        1
    );
    let off = claim(&pooled, "storage:block_cloning_off");
    let Check::CommandSucceeds { argv } = &off.check else {
        panic!("a yes or no: {:?}", off.check);
    };
    assert_eq!(argv[..2], ["sh", "-c"]);
    let script = &argv[2];
    let compatibility = atomos_config::schema::storage::COMPATIBILITY;
    // On a pool of the feature set every pool is created with, whose block
    // cloning is enabled: a pool that cannot clone would count nought
    // whatever the switch.
    for step in [
        format!("zpool create -o compatibility={compatibility} -o cachefile=none "),
        "[ \"$(zpool get -H -o value feature@block_cloning \"$pool\")\" = enabled ]".to_owned(),
        // Synced first, so that no block of the original is dirty -- a dirty
        // block is copied whatever the switch -- and after, so that the
        // pool has counted what the copy cloned.
        "zpool sync \"$pool\" && cp \"$at/original\" \"$at/copy\" && zpool sync \"$pool\""
            .to_owned(),
        "cmp \"$at/original\" \"$at/copy\"".to_owned(),
        "cloned=$(zpool get -H -p -o value bcloneused \"$pool\")".to_owned(),
        "enabled=$(cat /sys/module/zfs/parameters/zfs_bclone_enabled)".to_owned(),
    ] {
        assert!(script.contains(&step), "{step} in {script}");
    }
    assert!(
        script.ends_with("[ \"$cloned\" = 0 ] && [ \"$enabled\" = 0 ]"),
        "{script}"
    );
    // On a file of memory, and the pool destroyed whatever happened.
    assert!(
        script.starts_with("file=/run/atomos-block-cloning.img "),
        "{script}"
    );
    assert!(script.contains("trap 'zpool destroy -f"), "{script}");
    // Broken by cloning on, which OpenZFS reads at every copy, and mended
    // by it off.
    assert_eq!(
        off.breaker,
        Breaker::Commands {
            breaks: "echo 1 > /sys/module/zfs/parameters/zfs_bclone_enabled".to_owned(),
            mends: "echo 0 > /sys/module/zfs/parameters/zfs_bclone_enabled".to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    assert_eq!(off.origin.field(), "pools.name");
    // A machine without a pool loads no ZFS and claims none of it.
    assert!(
        !claims("")
            .iter()
            .any(|claim| claim.id == "storage:block_cloning_off")
    );
}

/// Verifies: REQ-STORAGE-349. Technique: partition. Oracle: specification.
#[test]
fn direct_io_off_is_claimed_once_by_an_o_direct_write_the_pool_counts_as_none() {
    // The coordinator, 2026-12-30 09:13 (D-20261230-0913, after the owner's
    // word on block cloning): Direct I/O off until OpenZFS mends its issue
    // 20459, on every machine with a pool.
    let pooled = claims(&two_pools(true));
    assert_eq!(
        pooled
            .iter()
            .filter(|claim| claim.id == "storage:direct_io_off")
            .count(),
        1
    );
    let off = claim(&pooled, "storage:direct_io_off");
    let Check::CommandSucceeds { argv } = &off.check else {
        panic!("a yes or no: {:?}", off.check);
    };
    assert_eq!(argv[..2], ["sh", "-c"]);
    let script = &argv[2];
    for step in [
        "zpool create -o cachefile=none -m \"$at\" \"$pool\" \"$file\"",
        // Requests OpenZFS would write directly but for the new file's
        // first record: a mebibyte each, from a page-aligned buffer, as
        // `dd` gives them.
        "dd if=\"$data\" of=\"$at/written\" bs=1M oflag=direct status=none",
        // Every write read back as it was written.
        "zpool sync \"$pool\" && cmp \"$data\" \"$at/written\"",
        // What the pool counts, never what was asked for.
        "direct=$(awk '$1 == \"direct_write_count\" { print $3 }' \
         \"/proc/spl/kstat/zfs/$pool/iostats\")",
        "enabled=$(cat /sys/module/zfs/parameters/zfs_dio_enabled)",
    ] {
        assert!(script.contains(step), "{step} in {script}");
    }
    assert!(
        script.ends_with("[ \"$direct\" = 0 ] && [ \"$enabled\" = 0 ]"),
        "{script}"
    );
    // On files of memory, and the pool destroyed whatever happened.
    assert!(
        script.starts_with("file=/run/atomos-direct-io.img && data=/run/atomos-direct-io.data "),
        "{script}"
    );
    assert!(script.contains("trap 'zpool destroy -f"), "{script}");
    // Broken by Direct I/O on, which OpenZFS reads at every request, and
    // mended by it off.
    assert_eq!(
        off.breaker,
        Breaker::Commands {
            breaks: "echo 1 > /sys/module/zfs/parameters/zfs_dio_enabled".to_owned(),
            mends: "echo 0 > /sys/module/zfs/parameters/zfs_dio_enabled".to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    assert_eq!(off.origin.field(), "pools.name");
    // A machine without a pool loads no ZFS and claims none of it.
    assert!(
        !claims("")
            .iter()
            .any(|claim| claim.id == "storage:direct_io_off")
    );
}

#[test]
fn openzfs_s_manual_feature_sets_and_disk_scripts_are_claimed_once() {
    // R-108 (Q-055: manual pages stay): the pages, the feature sets
    // `-o compatibility=` reads, and the scripts `zpool status -c` runs, on
    // a machine with a pool and nowhere else.
    let pooled = claims(&two_pools(true));
    for id in [
        "storage:manual",
        "storage:compatibility",
        "storage:status_scripts",
    ] {
        assert_eq!(
            pooled.iter().filter(|claim| claim.id == id).count(),
            1,
            "{id}"
        );
    }
    // The feature set asked for is the one every pool is created with --
    // the creating act's own, by the two-slot rule's one function, never a
    // word the configuration hands it -- so that a change of series moves
    // both (M19.24).
    let compatibility = claim(&pooled, "storage:compatibility");
    let Check::CommandSucceeds { argv } = &compatibility.check else {
        panic!("a yes or no");
    };
    assert_eq!(
        atomos_zfs_model::compatibility::created(None).name(),
        atomos_config::schema::storage::COMPATIBILITY
    );
    assert!(
        atomos_config::schema::storage::POOL_PROPERTIES
            .iter()
            .all(|(property, _)| *property != atomos_zfs_model::compatibility::PROPERTY)
    );
    let made = &argv[2];
    assert!(
        made.contains(&format!(
            "zpool create -o compatibility={} ",
            atomos_config::schema::storage::COMPATIBILITY
        )) && made.ends_with(&format!(
            "= {} ]",
            atomos_config::schema::storage::COMPATIBILITY
        )),
        "{made}"
    );
    let scripts = claim(&pooled, "storage:status_scripts");
    let Check::CommandSucceeds { argv } = &scripts.check else {
        panic!("a yes or no");
    };
    let script = &argv[2];
    // As root, which zpool refuses a script to unless told; its column, and
    // the file's path the script printed beside the disk's own name.
    assert!(
        script.contains("ZPOOL_SCRIPTS_AS_ROOT=1 zpool status -c upath"),
        "{script}"
    );
    assert!(script.contains("grep -qw upath"), "{script}");
    assert!(script.contains("-ge 2"), "{script}");
    // On a file of memory, and the pool destroyed whatever happened.
    assert!(script.contains("trap 'zpool destroy -f"), "{script}");
    assert!(
        matches!(&scripts.breaker, Breaker::Commands { breaks, mends, outcome: Outcome::Otherwise }
            if breaks.contains("mv /usr/libexec/zfs/zpool.d ")
                && mends.ends_with(" /usr/libexec/zfs/zpool.d"))
    );
    assert!(
        !claims("")
            .iter()
            .any(|claim| claim.id == "storage:status_scripts")
    );
}

#[test]
fn a_pool_is_the_machine_s_to_create_and_its_claims_say_so() {
    // The pool's own claims and the journal's on it: built, on any target, since the machine
    // creates the pool at its first start (Q-370) -- and where the pool is
    // encrypted and its keys are in a vault a TPM opens (decision 0258).
    let source = indoc! {"
        target: installation
        pools:
          - name: data
            disks: 1
            datasets:
              - name: srv
                path: /srv
    "};
    let vm = source
        .replace("target: installation", "target: vm")
        .replace("disks: 1\n", "disks: 1\n    capacity: 8GiB\n");
    let sealed =
        source.replace("disks: 1\n", "disks: 1\n    encrypted: true\n") + "vault:\n  unlock: tpm\n";
    for source in [source, vm.as_str(), sealed.as_str()] {
        let claims = claims(source);
        let pooled: Vec<&Expectation> = claims
            .iter()
            .filter(|claim| {
                ["storage:", "journal:kept", "journal:dataset"]
                    .iter()
                    .any(|start| claim.id.starts_with(start))
            })
            .collect();
        assert!(pooled.len() >= 14, "{pooled:?}");
        for claim in &pooled {
            assert!(
                !matches!(&claim.check, Check::Unbuilt { .. }),
                "{}: {:?}",
                claim.id,
                claim.check
            );
        }
    }
}

#[test]
fn a_machine_without_a_pool_claims_nothing_of_zfs_and_mounts_no_dataset() {
    // No pool written, and one emptied in code: no dataset is mounted, and
    // nothing is claimed of ZFS -- no host ID, no ARC, no `zed` -- since a
    // machine without a pool loads none of it.
    let without = built("");
    let mut emptied = built(MIRRORED);
    emptied.pools.clear();
    for config in [without, emptied] {
        assert!(config.datasets().is_empty(), "{config:?}");
        assert!(
            !derive(&config)
                .iter()
                .any(|claim| claim.id.starts_with("storage:")),
            "{config:?}"
        );
    }
}

/// An encrypted first pool, its dataset's key the vault's and its own two --
/// the journal's and the device vault's -- the early key's (Q-399); and a
/// second pool encrypted beside it.
const EARLY: &str = indoc! {"
    vault:
      unlock: passphrase
    pools:
      - name: data
        disks: 1
        encrypted: true
        datasets:
          - name: srv
            path: /srv
      - name: safe
        disks: 1
        encrypted: true
        datasets:
          - name: papers
            path: /var/papers
"};

/// The blocks of a project whose network `lan` hands out addresses: Kea's
/// leases, which the first pool keeps (decision 0094).
const LEASED: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: lan
        range: 192.168.10.0/24
        vlan: 10
        dhcp: 192.168.10.100-192.168.10.200
"};

/// Every claim the machine `gw` of `source` is asked where it serves
/// [`LEASED`]'s network too, and keeps state on its first pool.
fn leased(source: &str) -> Vec<Expectation> {
    claims_on(
        LEASED,
        &format!("{source}networks:\n  - network: lan\n    role: provider\n"),
    )
}

/// Whether `check` holds where each of `tools` is a script of its own, with
/// `moments` -- lines of a unit, a property and its value -- in a file the
/// scripts may read as `$MOMENTS`.
fn holds_with(check: &Check, tools: &[(&str, &str)], moments: &str) -> bool {
    let Check::CommandSucceeds { argv } = check else {
        panic!("a yes or no: {check:?}");
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-early-claim-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let directory = temporary.path();
    for (tool, script) in tools {
        atomos_testkit::executable::write(
            directory.join(tool),
            format!("#!/bin/sh\n{script}\n"),
            0o755,
        );
    }
    std::fs::write(directory.join("moments"), moments).expect("written");
    atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .env("PATH", format!("{}:/usr/bin:/bin", directory.display()))
        .env("MOMENTS", directory.join("moments"))
        .status()
        .expect("sh runs")
        .success()
}

#[test]
fn an_encrypted_first_pool_claims_its_early_datasets_encrypted_each_its_own_root() {
    let claims = leased(EARLY);
    let early = claim(&claims, "storage:early_encrypted/data");
    assert_eq!(early.origin.field(), "pools.encrypted");
    assert!(matches!(early.breaker, Breaker::Unbreakable(..)));
    let check = inside(&early.check);
    let Check::CommandSucceeds { argv } = check else {
        panic!("{check:?}");
    };
    assert!(
        argv[2].contains(
            "for dataset in 'data/atomos-journal' 'data/atomos-kea' 'data/atomos-timesync' \
             'data/atomos-timers' 'data/atomos-keyring';"
        ),
        "{argv:?}"
    );
    // Each its own encryption root, the key loaded, raw.
    let zfs = |answer: &str| [("zfs", answer.to_owned())];
    let own = "for last; do :; done; printf 'aes-256-gcm\\navailable\\nraw\\n%s\\n' \"$last\"";
    assert!(holds_with(check, &[("zfs", own)], ""));
    for not in [
        // A key it inherits from the pool's root, not one of its own.
        "printf 'aes-256-gcm\\navailable\\nraw\\ndata\\n'",
        "for last; do :; done; printf 'aes-256-gcm\\nunavailable\\nraw\\n%s\\n' \"$last\"",
        "for last; do :; done; printf 'off\\n-\\nnone\\n%s\\n' \"$last\"",
    ] {
        let [(tool, script)] = zfs(not);
        assert!(!holds_with(check, &[(tool, &script)], ""), "{not}");
    }
    // The journal and the kept state are among the pool's encrypted
    // datasets now, as the declared one is.
    let encrypted = inside(&claim(&claims, "storage:encrypted/data").check).clone();
    let Check::CommandSucceeds { argv } = &encrypted else {
        panic!("{encrypted:?}");
    };
    assert!(
        argv[2].starts_with(
            "for dataset in 'data/srv' 'data/atomos-journal' 'data/atomos-kea' \
             'data/atomos-timesync' 'data/atomos-timers';"
        ),
        "{argv:?}"
    );
}

#[test]
fn the_early_key_is_claimed_given_at_the_prompt_and_its_units_ended() {
    // Partition of where a dataset's key is read from: the prompt it is
    // given at every start -- the key derived, kept nowhere (decision 0258
    // as amended 2026-12-23) -- holds; a file does not.
    let claims = claims(EARLY);
    let prompted = claim(&claims, "storage:early_key_prompted/data");
    let check = inside(&prompted.check);
    let answering = |location: &str| {
        format!("case \"$*\" in *keylocation*) echo {location} ;; *) exit 2 ;; esac")
    };
    assert!(holds_with(check, &[("zfs", &answering("prompt"))], ""));
    assert!(!holds_with(
        check,
        &[("zfs", &answering("file:///etc/zfs/early.key"))],
        ""
    ));
    let Check::CommandSucceeds { argv } = check else {
        panic!("{check:?}");
    };
    // Held by nothing once the machine is up: the unit that loaded it, and
    // the early unit, ended.
    assert!(
        argv[2].ends_with(
            "[ ! -e '/run/credentials/atomos-early-key.service' ] && [ ! -e /run/atomos-early ]"
        ),
        "{argv:?}"
    );
    let Breaker::Commands { breaks, mends, .. } = &prompted.breaker else {
        panic!("{:?}", prompted.breaker);
    };
    assert!(breaks.contains("keylocation=file://"), "{breaks}");
    assert_eq!(mends, "zfs set keylocation=prompt 'data/atomos-journal'");
}

#[test]
fn the_order_is_claimed_the_early_key_then_its_datasets_then_the_vault_then_the_rest() {
    let claims = claims(EARLY);
    let order = claim(&claims, "storage:early_order/data");
    assert!(matches!(
        order.breaker,
        Breaker::Unbreakable(atomos_config::expectations::Why::Elsewhere, _)
    ));
    let check = inside(&order.check);
    // systemctl, answering as this boot had it.
    let systemctl = "grep -F -- \"$4 ${2#--property=} \" \"$MOMENTS\" | cut -d' ' -f3";
    let boot = |moments: &[(&str, &str, u64)]| {
        moments
            .iter()
            .map(|(unit, property, at)| format!("{unit} {property} {at}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let in_order = [
        (
            "atomos-early-unlock.service",
            "ActiveEnterTimestampMonotonic",
            10,
        ),
        (
            "atomos-early-key.service",
            "ExecMainExitTimestampMonotonic",
            20,
        ),
        ("var-log-journal.mount", "ActiveEnterTimestampMonotonic", 30),
        (
            "var-lib-atomos\\x2dkeyring-vault.mount",
            "ActiveEnterTimestampMonotonic",
            31,
        ),
        (
            "atomos-keyring.service",
            "ActiveEnterTimestampMonotonic",
            40,
        ),
        (
            "atomos-pool-key-data.service",
            "ExecMainStartTimestampMonotonic",
            50,
        ),
        (
            "atomos-pool-key-safe.service",
            "ExecMainStartTimestampMonotonic",
            51,
        ),
    ];
    assert!(holds_with(
        check,
        &[("systemctl", systemctl)],
        &boot(&in_order)
    ));
    // Each moment out of its place, or never reached, fails it.
    for (at, moment) in [
        // The key loaded before the early unit opened it.
        (1, 5),
        // The journal mounted before the early key was loaded.
        (2, 15),
        // The device vault mounted after the vault was opened.
        (3, 45),
        // The vault opened before its dataset was there.
        (4, 25),
        // A key the vault derives loaded before the vault was open.
        (6, 35),
        // A unit that never got there.
        (5, 0),
    ] {
        let mut moments = in_order;
        moments[at].2 = moment;
        assert!(
            !holds_with(check, &[("systemctl", systemctl)], &boot(&moments)),
            "{moments:?}"
        );
    }
}

#[test]
fn no_early_key_is_claimed_for_a_plain_first_pool_and_one_is_however_the_vault_opens() {
    let early = |claims: &[Expectation]| {
        claims
            .iter()
            .any(|expectation| expectation.id.starts_with("storage:early_"))
    };
    assert!(!early(&claims(&two_pools(true))));
    assert!(!early(&claims(MIRRORED)));
    // The TPM's way opens the early key as the passphrase's does
    // (decision 0258).
    assert!(early(&claims(
        &EARLY.replace("unlock: passphrase", "unlock: tpm")
    )));
}

#[test]
fn the_journal_the_device_vault_and_each_kept_place_are_claimed_to_keep_room_of_their_own() {
    // Q-287: the journal, sized from the pool, what journald fills of it --
    // a tenth, at most 4 GiB -- and the room of its writes above it
    // (decision 0100); the least room a place keeps for the device vault,
    // Kea's leases, the clock's saved time and the timers' records (decision
    // 0094), each its dataset's reservation. Read back and judged by
    // `atomos-pools reserved`, by the one reckoning of the journal's room
    // the act that sets it calls, for the machine's journals (archreview
    // r21, r35): no shell, no `zfs get`, the words the reserve unit's.
    let room = atomos_config::state::LEAST_ROOM.to_string();
    let sized = leased(EARLY);
    let reserved = claim(&sized, "storage:reserved/data");
    let Check::CommandSucceeds { argv } = &reserved.check else {
        panic!("{:?}", reserved.check);
    };
    let journals = atomos_journal::room::TESTED_JOURNALS.to_string();
    assert_eq!(
        argv,
        &[
            "/usr/lib/atomos/atomos-pools",
            "reserved",
            "data",
            journals.as_str(),
            "data/atomos-journal",
            "journal",
            "data/atomos-keyring",
            room.as_str(),
            "data/atomos-kea",
            room.as_str(),
            "data/atomos-timesync",
            room.as_str(),
            "data/atomos-timers",
            room.as_str(),
        ]
    );
    let Breaker::Commands { breaks, mends, .. } = &reserved.breaker else {
        panic!("{:?}", reserved.breaker);
    };
    assert_eq!(
        breaks,
        "zfs set reservation=none 'data/atomos-journal' && zfs set reservation=none \
         'data/atomos-keyring' && zfs set reservation=none 'data/atomos-kea' && zfs set \
         reservation=none 'data/atomos-timesync' && zfs set reservation=none \
         'data/atomos-timers'"
    );
    assert_eq!(
        mends,
        "systemctl restart 'atomos-pool-reserve-data.service'"
    );
}

#[test]
fn a_pool_s_properties_are_claimed_through_the_pools_program_by_its_role_and_share() {
    // Decision 0054, Q-509 and the review of poolhardening (findings 4
    // and 7): read back through ZFS's library by `atomos-pools
    // properties` -- no shell, no `zpool get` or `zfs get` -- its role's
    // failure mode, its root's properties as set, and its headroom by the
    // share the configuration writes, or `standard`: the share of the
    // medium the machine reads of the pool's own members.
    let machine = claims(MIRRORED);
    let properties = claim(&machine, "storage:properties/data");
    let Check::CommandSucceeds { argv } = &properties.check else {
        panic!("{:?}", properties.check);
    };
    assert_eq!(
        argv[..15],
        [
            "/usr/lib/atomos/atomos-pools",
            "properties",
            "data",
            "wait",
            "standard",
            "compression=lz4",
            "atime=off",
            "xattr=sa",
            "dnodesize=auto",
            "acltype=posixacl",
            "redundant_metadata=all",
            "setuid=off",
            "devices=off",
            "mountpoint=legacy",
            "canmount=off",
        ]
    );
    // Each dataset of it after the root's, with its profile's properties
    // (roadmap M19.20): the declared one without `holds` files of every
    // kind's, the journal's its own, Zstandard.
    let after = |dataset: &str| {
        let at = argv
            .iter()
            .position(|word| word == dataset)
            .unwrap_or_else(|| panic!("{dataset} in {argv:?}"));
        argv[at + 1..at + 6].to_vec()
    };
    let files = [
        "recordsize=128K",
        "compression=lz4",
        "logbias=latency",
        "primarycache=all",
        "secondarycache=all",
    ];
    assert_eq!(after("data/srv"), files);
    let journal = [
        "recordsize=128K",
        "compression=zstd",
        "logbias=latency",
        "primarycache=all",
        "secondarycache=all",
    ];
    assert_eq!(after("data/atomos-journal"), journal);
    // No claim of its own where the dataset writes neither `holds` nor
    // `zfs`: the pool's holds its profile.
    assert!(
        machine
            .iter()
            .all(|claim| !claim.id.starts_with("storage:profile/"))
    );
    let written = claims(&MIRRORED.replace("disks: 2", "disks: 2\n    headroom: 7%"));
    let Check::CommandSucceeds { argv } = &claim(&written, "storage:properties/data").check else {
        panic!("a command");
    };
    assert_eq!(argv[4], "7");
}

/// Verifies: roadmap M19.20 (a dataset whose configuration writes its
/// properties holds them on the running machine, each claim placed at the
/// key that says them). Technique: equivalence partitioning -- `holds`, a
/// `zfs` block, neither. Oracle: specification (the profile table; the
/// block's own keys over files of every kind's).
#[test]
fn a_dataset_that_writes_its_properties_is_claimed_at_the_key_that_says_them() {
    let holding = claims(&MIRRORED.replace("path: /srv", "path: /srv\n        holds: database"));
    let profile = claim(&holding, "storage:profile/data/srv");
    assert_eq!(profile.origin.field(), "pools.datasets.holds");
    assert!(profile.origin.line().is_some());
    let Check::CommandSucceeds { argv } = &profile.check else {
        panic!("{:?}", profile.check);
    };
    // It alone, nothing of its pool's.
    assert_eq!(
        argv[..],
        [
            "/usr/lib/atomos/atomos-pools",
            "profile",
            "data/srv",
            "recordsize=32K",
            "compression=lz4",
            "logbias=latency",
            "primarycache=all",
            "secondarycache=all",
        ]
    );
    let (breaks, mends, outcome) = crate::common::claims::commands(&profile.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert_eq!(breaks, "zfs set primarycache=none 'data/srv'");
    assert_eq!(mends, "zfs set primarycache=all 'data/srv'");

    let own = claims(&MIRRORED.replace(
        "path: /srv",
        "path: /srv\n        zfs:\n          logbias: throughput\n          \
         primarycache: none\n          quota: 1GiB",
    ));
    let profile = claim(&own, "storage:profile/data/srv");
    // The first key the block writes, in the block's order.
    assert_eq!(profile.origin.field(), "pools.datasets.zfs.primarycache");
    let Check::CommandSucceeds { argv } = &profile.check else {
        panic!("{:?}", profile.check);
    };
    assert_eq!(
        argv[2..],
        [
            "data/srv",
            "recordsize=128K",
            "compression=lz4",
            "logbias=throughput",
            "primarycache=none",
            "secondarycache=all",
            "quota=1073741824",
        ]
    );
    let Breaker::Commands { breaks, .. } = &profile.breaker else {
        panic!("{:?}", profile.breaker);
    };
    assert_eq!(breaks, "zfs set primarycache=all 'data/srv'");
}

/// Each dataset atomos makes on the first pool, by its claim, with its
/// name and its root's owner and mode, as its module makes them.
const OWNED: [(&str, &str, &str); 6] = [
    ("storage:owned/srv", "data/srv", "root:root 755"),
    (
        "storage:owned/var/log/journal",
        "data/atomos-journal",
        "root:systemd-journal 2755",
    ),
    (
        "storage:owned/var/lib/kea",
        "data/atomos-kea",
        "_kea:_kea 750",
    ),
    (
        "storage:owned/var/lib/systemd/timesync",
        "data/atomos-timesync",
        "atomos-time:atomos-time 755",
    ),
    (
        "storage:owned/var/lib/systemd/timers",
        "data/atomos-timers",
        "root:root 755",
    ),
    (
        "storage:owned/var/lib/atomos-keyring/vault",
        "data/atomos-keyring",
        "root:root 755",
    ),
];

#[test]
fn every_dataset_atomos_makes_is_root_s_or_its_module_s_never_a_user_s_of_the_moment() {
    // Stage 3 of 6004d425: a pool made by a user of the moment left the
    // device vault's root to its uid, and the keyring could not write the
    // vault. Each dataset atomos makes -- the one declared, the journal's,
    // Kea's leases', the clock's saved time's, the timers' records' and the
    // device vault's -- claims its root's owner and
    // mode, as its module makes them.
    let source = format!(
        "vault:\n  unlock: passphrase\n{}",
        MIRRORED.replace("disks: 2\n", "disks: 2\n    encrypted: true\n")
    );
    let asked = leased(&source);
    let owned: Vec<&str> = asked
        .iter()
        .filter(|claim| claim.id.starts_with("storage:owned/"))
        .map(|claim| claim.id.as_str())
        .collect();
    assert_eq!(
        owned,
        [
            "storage:owned/srv",
            "storage:owned/var/log/journal",
            "storage:owned/var/lib/kea",
            "storage:owned/var/lib/systemd/timesync",
            "storage:owned/var/lib/systemd/timers",
            "storage:owned/var/lib/atomos-keyring/vault",
        ]
    );
    for (id, dataset, wanted) in OWNED {
        let owned = claim(&asked, id);
        assert_eq!(owned.origin.field(), "pools.name", "{id}");
        assert_eq!(owned.origin.line(), Some(4), "{id}");
        let place = id.trim_start_matches("storage:owned");
        // Broken as a user of the moment that made it would have left it --
        // the first uid systemd hands one -- and mended by giving it back.
        let (breaks, mended, outcome) = crate::common::claims::commands(&owned.breaker);
        assert_eq!(outcome, Outcome::Otherwise, "{id}");
        assert_eq!(breaks, &format!("chown 61184:61184 '{place}'"), "{id}");
        let (user_group, mode) = wanted.split_once(' ').expect("an owner and a mode");
        assert_eq!(
            mended,
            &format!("chown '{user_group}' '{place}' && chmod {mode} '{place}'"),
            "{id}"
        );
        // What the machine says decides it: the dataset seen at its place,
        // and its root's owner, group and mode, asked of stat as written.
        let check = inside(&owned.check);
        let stat = |says: &str| {
            format!(
                "[ \"$1 $2 $3\" = '-c %U:%G %a {place}' ] && echo '{says}' || echo 'asked: {}'",
                "$*"
            )
        };
        let findmnt = format!("echo {dataset}");
        assert!(
            holds_with(check, &[("findmnt", &findmnt), ("stat", &stat(wanted))], ""),
            "{id}"
        );
        // Left to a user of the moment, or a mode of another, it fails.
        for says in [
            "61184:61184 755",
            &wanted
                .replace(" 755", " 700")
                .replace(" 2755", " 755")
                .replace(" 750", " 755"),
        ] {
            assert!(
                !holds_with(check, &[("findmnt", &findmnt), ("stat", &stat(says))], ""),
                "{id}: {says}"
            );
        }
        // And so does the directory under the dataset, where another
        // filesystem, or none, is seen there.
        assert!(
            !holds_with(
                check,
                &[("findmnt", "echo tmpfs"), ("stat", &stat(wanted))],
                ""
            ),
            "{id}"
        );
    }

    // A machine with no device vault on its pool claims none of it.
    let without = claims(MIRRORED);
    assert!(
        !without
            .iter()
            .any(|claim| claim.id == "storage:owned/var/lib/atomos-keyring/vault")
    );
    assert!(without.iter().any(|claim| claim.id == "storage:owned/srv"));
}

/// Verifies: REQ-PERM-276. Technique: partition. Oracle: specification.
#[test]
fn a_person_s_home_a_dataset_holds_claims_the_home_is_hers_and_closed() {
    // A dataset's top is root's as ZFS makes it, and hides the home the
    // image made the person's: her session could write nothing of its own
    // there -- its secrets and alarms among it. Three claims for each home a
    // dataset holds, at the home or above it -- its owner, its group and its
    // mode, each asked by the daemon and broken by its own breaker of the
    // kind, which puts back what it found (D-20261223-0423-2); a service
    // account has no home, and a dataset elsewhere is root's as it was made.
    let people = "users:\n  - name: ada\n    shell: /bin/bash\n    service: false\n  - name: \
                  bea\n    shell: /bin/bash\n    service: false\n  - name: svc\n    service: \
                  true\n";
    let pool =
        |datasets: &str| format!("pools:\n  - name: data\n    disks: 1\n    datasets:\n{datasets}");
    let homes = |asked: &[Expectation]| -> Vec<String> {
        asked
            .iter()
            .filter(|claim| {
                ["storage:owner", "storage:group", "storage:mode"]
                    .iter()
                    .any(|kind| claim.id.starts_with(kind))
            })
            .map(|claim| claim.id.clone())
            .collect()
    };
    let at_her_home = claims(&format!(
        "{people}{}",
        pool(
            "      - name: ada\n        path: /home/ada\n      - name: svc\n        path: \
             /home/svc\n      - name: srv\n        path: /srv\n"
        )
    ));
    let hers = [
        "storage:owner/home/ada",
        "storage:group/home/ada",
        "storage:mode/home/ada",
    ];
    assert_eq!(homes(&at_her_home), hers);
    // Her dataset is asked as her home; the declared ones
    // beside it as datasets made root's.
    let owned: Vec<&str> = at_her_home
        .iter()
        .filter(|claim| {
            ["storage:owned/home", "storage:owned/srv"]
                .iter()
                .any(|declared| claim.id.starts_with(declared))
        })
        .map(|claim| claim.id.as_str())
        .collect();
    assert_eq!(owned, ["storage:owned/home/svc", "storage:owned/srv"]);
    let above = claims(&format!(
        "{people}{}",
        pool("      - name: homes\n        path: /home\n")
    ));
    assert_eq!(
        homes(&above),
        [
            "storage:owner/home/ada",
            "storage:group/home/ada",
            "storage:mode/home/ada",
            "storage:owner/home/bea",
            "storage:group/home/bea",
            "storage:mode/home/bea"
        ]
    );
    assert!(above.iter().any(|claim| claim.id == "storage:owned/home"));
    // A dataset beside the homes holds none.
    assert_eq!(
        homes(&claims(&format!(
            "{people}{}",
            pool("      - name: srv\n        path: /srv\n")
        ))),
        Vec::<String>::new()
    );

    for asked in [&at_her_home, &above] {
        hers_and_closed(asked, hers);
    }
}

/// Each of `hers`, the claims of `ada`'s home among `asked`: her, her group
/// and `0700`, asked by the daemon at her line of `users`, at the third
/// level, and broken by the daemon's own breaker of its kind.
fn hers_and_closed(asked: &[Expectation], hers: [&str; 3]) {
    let path = "/home/ada".to_owned();
    for (id, check) in [
        (
            hers[0],
            Check::FileOwner {
                path: path.clone(),
                owner: "ada".to_owned(),
            },
        ),
        (
            hers[1],
            Check::FileGroup {
                path: path.clone(),
                group: "ada".to_owned(),
            },
        ),
        (
            hers[2],
            Check::FileMode {
                path: path.clone(),
                bits: 0o700,
            },
        ),
    ] {
        let home = claim(asked, id);
        assert_eq!(home.check, check, "{id}");
        assert_eq!(home.origin.field(), "users.name", "{id}");
        assert_eq!(home.origin.line(), Some(2), "{id}");
        assert_eq!(
            home.level,
            atomos_config::expectations::Level::Three,
            "{id}"
        );
        assert_eq!(home.breaker, Breaker::OfItsKind, "{id}");
    }
}

#[test]
fn a_mode_is_claimed_as_stat_says_it() {
    // The mode as stat says it is the mode as the claim writes it: the
    // setgid bit in front, no nought before it.
    let directory = tempfile::Builder::new()
        .prefix("atomos-owned-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives the directory it just made the mode it reads back"
    )]
    std::fs::set_permissions(
        directory.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o2755),
    )
    .expect("its mode");
    let said = atomos_testkit::run::command("stat")
        .args(["-c", "%a"])
        .arg(directory.path())
        .output()
        .expect("stat runs");
    assert_eq!(String::from_utf8_lossy(&said.stdout), "2755\n");
}

/// Verifies: REQ-STORAGE-353. Requirement: the claims read a pool's key's
/// unit by the one rule that lays it -- its credentials claimed gone and its
/// start claimed after the vault's only where the pool holds a dataset of
/// its own key. Technique: partition -- an encrypted pool of the early
/// key's datasets alone beside one of a dataset of its own key. Oracle:
/// specification (REQ-STORAGE-353: no such unit is laid for the first).
#[test]
fn a_pool_s_key_unit_is_claimed_only_where_the_pool_has_one() {
    let claims = claims(indoc! {"
        vault:
          unlock: passphrase
        pools:
          - name: data
            disks: 1
            encrypted: true
            holds: [state]
          - name: safe
            disks: 1
            encrypted: true
            datasets:
              - name: papers
                path: /var/papers
    "});
    let script = |id: &str| {
        let Check::CommandSucceeds { argv } = inside(&claim(&claims, id).check) else {
            panic!("{id} is a command's");
        };
        argv[2].clone()
    };
    let early = script("storage:key_not_on_disk/data");
    assert!(!early.contains("/run/credentials/"), "{early}");
    let own = script("storage:key_not_on_disk/safe");
    assert!(
        own.ends_with("[ ! -e '/run/credentials/atomos-pool-key-safe.service' ]"),
        "{own}"
    );
    let order = script("storage:early_order/data");
    assert!(order.contains("atomos-pool-key-safe.service"), "{order}");
    assert!(!order.contains("atomos-pool-key-data.service"), "{order}");
}

/// Verifies: M19.76. Technique: partition -- ZFS's device's mode, owner,
/// group and kind, each a claim of its own of the kind the test daemon
/// asks without a shell. Oracle: specification -- attack-r35-1's ruling
/// (`root:root`, `0600`, the kernel's character device), `udevadm(8)`.
///
/// ZFS's device root's alone on a machine with a pool, asked at every start
/// (attack-r35-1), once for the machine: its mode broken by OpenZFS's own
/// rule alone, its owner, group and kind by the daemon's breakers of their
/// kinds.
#[test]
fn zfs_s_device_is_claimed_root_s_alone_and_broken_by_openzfs_s_rule_alone() {
    let pooled = claims(&two_pools(true));
    for (id, check) in [
        (
            "storage:zfs_device",
            Check::FileMode {
                path: "/dev/zfs".to_owned(),
                bits: 0o600,
            },
        ),
        (
            "storage:zfs_device_owner",
            Check::FileOwner {
                path: "/dev/zfs".to_owned(),
                owner: "root".to_owned(),
            },
        ),
        (
            "storage:zfs_device_group",
            Check::FileGroup {
                path: "/dev/zfs".to_owned(),
                group: "root".to_owned(),
            },
        ),
        (
            "storage:zfs_device_kind",
            Check::PathIs {
                path: "/dev/zfs".to_owned(),
                kind: PathKind::CharacterDevice,
            },
        ),
    ] {
        assert_eq!(
            pooled.iter().filter(|claim| claim.id == id).count(),
            1,
            "{id}"
        );
        let asked = claim(&pooled, id);
        assert_eq!(asked.check, check, "{id}");
        assert_eq!(asked.origin.field(), "pools.name", "{id}");
        if id != "storage:zfs_device" {
            assert_eq!(asked.breaker, Breaker::OfItsKind, "{id}");
        }
    }
    let device = claim(&pooled, "storage:zfs_device");
    let Breaker::Commands { breaks, mends, .. } = &device.breaker else {
        panic!("broken by commands: {:?}", device.breaker);
    };
    let replayed =
        "udevadm control --reload && udevadm trigger --settle --action=change /sys/class/misc/zfs";
    assert_eq!(
        breaks,
        &format!(
            "mv /etc/udev/rules.d/91-atomos-zfs.rules /run/atomos-broken-zfs.rules && {replayed}"
        )
    );
    assert_eq!(
        mends,
        &format!(
            "mv /run/atomos-broken-zfs.rules /etc/udev/rules.d/91-atomos-zfs.rules && {replayed}"
        )
    );
    // The rule its breaker lays aside is the one the storage module lays;
    // a machine without a pool claims nothing of ZFS
    // (`a_machine_without_a_pool_claims_nothing_of_zfs_and_mounts_no_dataset`).
    assert!(breaks.contains(atomos_config::schema::storage::ZFS_DEVICE_RULE));
}

/// Whether the claim `check` holds on a machine whose ID is `id`, whose C
/// library says the host ID `library` and whose OpenZFS module says it holds
/// `module`: [`decides_reading`], with `hostid` the stand-in, and the two
/// files the claim reads -- `/etc/machine-id` and the module's answer.
fn said_alike(check: &Check, id: &str, (library, module): (&str, &str)) -> bool {
    decides_reading(
        check,
        "hostid",
        library,
        &[
            ("/etc/machine-id", format!("{id}\n").as_str()),
            (
                "/proc/sys/kernel/spl/hostid",
                format!("{module}\n").as_str(),
            ),
        ],
    )
}

// SPDX-License-Identifier: Apache-2.0

//! The pools a file declares, on ZFS (decision 0054): imported, their
//! integrity, health and encryption, their datasets mounted -- and what a
//! machine with a pool is beside them: its host ID, its ARC, and `zed`.

use atomos_config::expectations::{Breaker, Check, Expectation, derive};
use indoc::indoc;

use super::{argv, check_of, config, decides, inside};

/// One pool of two disks, mirrored, with one dataset.
const MIRRORED: &str = indoc! {"
    name: gw
    storage:
      pools:
        - name: data
          disks: 2
          subvolumes:
            - name: srv
              path: /srv
"};

/// The claim `id` of `claims`.
fn claim<'a>(claims: &'a [Expectation], id: &str) -> &'a Expectation {
    claims
        .iter()
        .find(|expectation| expectation.id == id)
        .unwrap_or_else(|| panic!("no claim {id}"))
}

#[test]
fn integrity_is_claimed_from_whichever_side_was_asked_for() {
    // On: a mirror among the pool's devices, which is what repairs a block a
    // checksum finds wrong -- not "more than one disk", which a stripe of two
    // passes. Off: none -- a pool that quietly ended up mirrored is a
    // surprise about where the capacity went.
    let mirror = "data\n  mirror-0\n    sda\n    sdb";
    let stripe = "data\n  sda\n  sdb";
    let on = derive(&config(MIRRORED));
    let integrity = claim(&on, "storage:integrity/data");
    assert_eq!(
        integrity.origin.line, None,
        "it was not written in the file"
    );
    assert!(decides(inside(&integrity.check), "zpool", mirror));
    assert!(!decides(inside(&integrity.check), "zpool", stripe));
    // A device whose name has `mirror-` inside it is no mirror.
    assert!(!decides(
        inside(&integrity.check),
        "zpool",
        "data\n  usb-mirror-0x1"
    ));
    assert!(matches!(integrity.breaker, Breaker::Unbreakable(..)));

    let off = derive(&config(&MIRRORED.replace(
        "      disks: 2\n",
        "      disks: 1\n      mirrored: false\n",
    )));
    let integrity = claim(&off, "storage:integrity/data");
    assert_eq!(integrity.origin.line, Some(6), "it was written on line 6");
    assert!(decides(inside(&integrity.check), "zpool", stripe));
    assert!(!decides(inside(&integrity.check), "zpool", mirror));
}

#[test]
fn a_pool_is_claimed_imported_and_never_broken_by_exporting_it() {
    let claims = derive(&config(MIRRORED));
    let imported = claim(&claims, "storage:imported/data");
    assert!(decides(inside(&imported.check), "zpool", "data"));
    // `data` is not `data2`.
    assert!(!decides(inside(&imported.check), "zpool", "data2"));
    assert!(matches!(imported.breaker, Breaker::Unbreakable(..)));
    assert_eq!(imported.origin.field, "storage.pools.name");
}

#[test]
fn a_pool_s_health_is_claimed_its_timers_and_each_run_once() {
    // Each timer active, broken by stopping it; each service run to its end
    // where the pool is imported -- the scrub's and the trim's broken by a
    // drop-in that makes them fail, the check of the devices' health only by
    // a failing device, and the room only by filling the pool.
    let expectations = derive(&config(MIRRORED));
    let active = |what: &str| {
        argv(&[
            "systemctl",
            "is-active",
            "--quiet",
            &format!("atomos-{what}-data.timer"),
        ])
    };
    let runs = |what: &str| {
        argv(&[
            "sh",
            "-c",
            &format!(
                "zpool list -H -o name 'data' >/dev/null 2>&1 && systemctl start \
                 'atomos-{what}-data.service'"
            ),
        ])
    };
    for (id, argv_of) in [
        ("storage:scrubbed_monthly/data", active("scrub")),
        ("storage:scrubs/data", runs("scrub")),
        ("storage:trimmed_weekly/data", active("trim")),
        ("storage:trims/data", runs("trim")),
        ("storage:errors_watched/data", active("device-errors")),
        ("storage:device_errors/data", runs("device-errors")),
        ("storage:room_watched/data", active("pool-room")),
        ("storage:room/data", runs("pool-room")),
    ] {
        assert_eq!(
            inside(&check_of(&expectations, id)),
            &Check::CommandSucceeds { argv: argv_of },
            "{id}"
        );
        let claim = claim(&expectations, id);
        assert_eq!(claim.origin.field, "storage.pools.name", "{id}");
        match (id, &claim.breaker) {
            ("storage:device_errors/data" | "storage:room/data", Breaker::Unbreakable(..)) => {}
            ("storage:scrubs/data" | "storage:trims/data", Breaker::Commands { breaks, .. }) => {
                assert!(breaks.contains("ExecStart=/bin/false"), "{breaks}");
            }
            (_, Breaker::Commands { breaks, mends }) => {
                assert!(breaks.starts_with("systemctl stop "), "{breaks}");
                assert!(mends.contains("systemctl start "), "{mends}");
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
        "name: gw\n{vault}storage:\n  pools:\n    - name: data\n      \
         disks: 1\n      mirrored: false\n      subvolumes:\n        - name: srv\n          \
         path: /srv\n    - name: safe\n      disks: 1\n      mirrored: false\n      \
         encrypted: {encrypted}\n      subvolumes:\n        - name: papers\n          path: \
         /var/papers\n"
    )
}

#[test]
fn encryption_is_claimed_in_both_directions() {
    // Each dataset atomos mounts from the pool asked about itself: on, the
    // cipher, its key loaded, and a key rather than a passphrase; off, none.
    let on = derive(&config(&two_pools(true)));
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
    let off = derive(&config(&two_pools(false)));
    let plain = inside(&claim(&off, "storage:encrypted/safe").check).clone();
    assert!(decides(&plain, "zfs", "off"));
    assert!(!decides(&plain, "zfs", "aes-256-gcm"));
    assert_eq!(
        claim(&off, "storage:encrypted/safe").origin.line,
        Some(15),
        "written on line 15"
    );
    // The first pool is not encrypted, and the journal on it is asked so.
    let journal = inside(&claim(&on, "storage:encrypted/data").check).clone();
    assert!(decides(&journal, "zfs", "off"));
}

#[test]
fn an_encrypted_pool_s_key_is_claimed_written_nowhere() {
    let on = derive(&config(&two_pools(true)));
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
    let Breaker::Commands { breaks, mends } = &key.breaker else {
        panic!("{:?}", key.breaker);
    };
    assert!(breaks.contains("keylocation=file://"), "{breaks}");
    assert_eq!(mends, "zfs set keylocation=prompt 'safe/papers'");
    // A plain pool has no key, and no claim about one.
    let off = derive(&config(&two_pools(false)));
    assert!(
        !off.iter()
            .any(|expectation| expectation.id.starts_with("storage:key_not_on_disk"))
    );
}

#[test]
fn a_dataset_claims_both_its_filesystem_and_its_identity() {
    let expectations = derive(&config(indoc! {"
        name: gw
        storage:
          pools:
            - name: data
              disks: 2
              subvolumes:
                - name: postgres
                  path: /var/lib/postgresql
    "}));
    // Of the filesystem seen there, mounted last: one laid over the dataset
    // hides it. Its whole name: `data/postgres` is not `data/postgres_old`.
    let mounted = inside(&check_of(
        &expectations,
        "storage:mounted/var/lib/postgresql",
    ))
    .clone();
    assert!(decides(&mounted, "findmnt", "zfs"));
    assert!(!decides(&mounted, "findmnt", "btrfs"));
    let dataset = inside(&check_of(
        &expectations,
        "storage:dataset/var/lib/postgresql",
    ))
    .clone();
    assert!(decides(&dataset, "findmnt", "data/postgres"));
    assert!(!decides(&dataset, "findmnt", "data/postgres_old"));
    let Check::CommandSucceeds { argv } = &dataset else {
        panic!("{dataset:?}");
    };
    assert!(
        argv[2].contains(
            "findmnt --noheadings --output SOURCE --mountpoint '/var/lib/postgresql' | tail -n 1"
        ),
        "{argv:?}"
    );
}

#[test]
fn the_declared_disk_count_is_claimed() {
    let expectations = derive(&config(&MIRRORED.replace("disks: 2", "disks: 4")));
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
    assert_eq!(disks.origin.field, "storage.pools.disks");
}

#[test]
fn the_machine_s_host_id_arc_and_zed_are_claimed_once() {
    let claims = derive(&config(&two_pools(true)));
    for id in ["storage:hostid", "storage:arc", "storage:zed_said"] {
        assert_eq!(
            claims.iter().filter(|claim| claim.id == id).count(),
            1,
            "{id}"
        );
    }
    // The host ID the C library reads is the machine ID's last group of
    // eight digits that is not all noughts: asked of this machine's own.
    let hostid = claim(&claims, "storage:hostid");
    let id = std::fs::read_to_string("/etc/machine-id").expect("this machine has an ID");
    let id = id.trim();
    let group = (0..4)
        .rev()
        .map(|at| &id[at * 8..at * 8 + 8])
        .find(|group| *group != "00000000")
        .expect("a machine ID is not nought");
    assert!(decides(&hostid.check, "hostid", group));
    assert!(!decides(&hostid.check, "hostid", "00000001"));
    assert!(
        matches!(&hostid.breaker, Breaker::Commands { breaks, .. } if breaks.contains("/etc/hostid"))
    );
    // The ARC's share as the module was loaded with it, worked out as the
    // load works it out.
    let Check::CommandSucceeds { argv } = &claim(&claims, "storage:arc").check else {
        panic!("a yes or no");
    };
    assert!(argv[2].contains("* 1024 * 50 / 100"), "{argv:?}");
    assert!(
        argv[2].contains("/sys/module/zfs/parameters/zfs_arc_max"),
        "{argv:?}"
    );
    let Check::CommandOutputContains { argv, needle } = &claim(&claims, "storage:zed_said").check
    else {
        panic!("what zed said");
    };
    assert!(argv.contains(&"--identifier=zed".to_owned()), "{argv:?}");
    assert_eq!(needle, "ZFS Event Daemon");
    // And zed confined, and running, as every daemon of a package's is.
    for id in [
        "hardening:confined/zfs-zed.service",
        "hardening:running/zfs-zed.service",
    ] {
        claim(&claims, id);
    }
    // A machine without a pool has none of it.
    let none = derive(&config("name: gw\n"));
    assert!(
        !none
            .iter()
            .any(|claim| claim.id.starts_with("storage:") || claim.id.contains("zfs-zed"))
    );
}

#[test]
fn a_pool_is_the_machine_s_to_create_and_its_claims_say_so() {
    // The pool's own claims, the journal's on it and PostgreSQL's, which
    // keeps its databases there: not built, on any target, as nothing creates
    // the pool yet (Q-370, M19.5) -- but the machine's own, which hold
    // without one.
    let source = indoc! {"
        name: gw
        target: installation
        storage:
          pools:
            - name: data
              disks: 1
              mirrored: false
              subvolumes:
                - name: srv
                  path: /srv
        postgres:
          databases:
            - name: notes
    "};
    let vm = format!(
        "{}vm:\n  pools:\n    - pool: data\n      size: 8GiB\n",
        source.replace("target: installation", "target: vm")
    );
    for source in [source, vm.as_str()] {
        let claims = derive(&config(source));
        let pooled: Vec<&Expectation> = claims
            .iter()
            .filter(|claim| {
                ["storage:", "journal:kept", "journal:dataset", "postgres:"]
                    .iter()
                    .any(|start| claim.id.starts_with(start))
                    || claim.id == "hardening:running/atomos-postgresql.service"
            })
            .collect();
        assert!(pooled.len() >= 14, "{pooled:?}");
        for claim in &pooled {
            let machine_s =
                ["storage:hostid", "storage:arc", "storage:zed_said"].contains(&claim.id.as_str());
            assert_eq!(
                matches!(&claim.check, Check::Unbuilt { why, .. } if why.contains("(M19.5)")),
                !machine_s,
                "{}: {:?}",
                claim.id,
                claim.check
            );
        }
    }
}

#[test]
fn a_machine_without_a_pool_claims_nothing_of_zfs_and_mounts_no_dataset() {
    // No storage at all, and -- as a configuration built in code may have,
    // where a file is refused for it -- a storage section with no pool left
    // in it: no dataset is mounted, and nothing is claimed of ZFS -- no host
    // ID, no ARC, no `zed` -- since a machine without a pool loads none of
    // it.
    let without = config("name: gw\n");
    let mut emptied = config(MIRRORED);
    emptied
        .storage
        .as_mut()
        .expect("the fixture's storage")
        .pools
        .clear();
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

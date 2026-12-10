// SPDX-License-Identifier: Apache-2.0

//! The pools a file declares: integrity, health, encryption and subvolumes.

use atomos_config::expectations::{Breaker, Check, derive};
use indoc::indoc;

use super::{argv, check_of, config, inside};

#[test]
fn integrity_is_claimed_from_whichever_side_was_asked_for() {
    // On: the data profile is mirrored, asked for as such -- "not single"
    // would let two copies on one disk pass. Off: it is unmirrored -- a pool
    // that quietly ended up mirrored is a surprise about where the capacity
    // went, and the file should be able to catch that too.
    let on = derive(&config(indoc! {"
        name: gw
        storage:
          pools:
            - name: data
              disks: 2
              subvolumes:
                - name: srv
                  path: /srv
    "}));
    let claim = on
        .iter()
        .find(|expectation| expectation.id == "storage:integrity/data")
        .expect("the integrity claim");
    assert!(
        matches!(inside(&claim.check), Check::CommandOutputContains { needle, .. } if needle == "Data, RAID1"),
        "{:?}",
        claim.check
    );
    assert_eq!(claim.origin.line, None, "it was not written in the file");

    let off = derive(&config(indoc! {"
        name: gw
        storage:
          pools:
            - name: data
              disks: 1
              enforce_integrity: false
              subvolumes:
                - name: srv
                  path: /srv
    "}));
    let claim = off
        .iter()
        .find(|expectation| expectation.id == "storage:integrity/data")
        .expect("the integrity claim");
    assert!(matches!(
        inside(&claim.check),
        Check::CommandOutputContains { .. }
    ));
    assert_eq!(claim.origin.line, Some(6), "it was written on line 6");
}

#[test]
fn a_pool_s_health_is_claimed_its_timers_and_each_run_once() {
    // V5: the scrub's timer and the error counters' timer active, broken by
    // stopping them; a scrub run to its end, broken by a drop-in that makes
    // it fail; and the counters' check passing, which only a failing device
    // breaks.
    let expectations = derive(&config(indoc! {"
        name: gw
        storage:
          pools:
            - name: data
              disks: 2
              subvolumes:
                - name: srv
                  path: /srv
    "}));
    // A timer active; a unit started where the pool's device is there.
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
                "[ -e '/dev/disk/by-label/data' ] && systemctl start 'atomos-{what}-data.service'"
            ),
        ])
    };
    for (id, argv_of) in [
        ("storage:scrubbed_monthly/data", active("scrub")),
        ("storage:scrubs/data", runs("scrub")),
        ("storage:balanced_monthly/data", active("balance")),
        ("storage:balances/data", runs("balance")),
        ("storage:errors_watched/data", active("device-errors")),
        ("storage:device_errors/data", runs("device-errors")),
    ] {
        assert_eq!(
            inside(&check_of(&expectations, id)),
            &Check::CommandSucceeds { argv: argv_of },
            "{id}"
        );
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .expect("claimed");
        assert_eq!(claim.origin.field, "storage.pools.name", "{id}");
        match (id, &claim.breaker) {
            ("storage:device_errors/data", Breaker::Unbreakable(..)) => {}
            ("storage:scrubs/data" | "storage:balances/data", Breaker::Commands { breaks, .. }) => {
                assert!(breaks.contains("ExecStart=/bin/false"), "{breaks}");
            }
            (_, Breaker::Commands { breaks, mends }) => {
                assert!(breaks.starts_with("systemctl stop "), "{breaks}");
                assert!(mends.contains("systemctl start "), "{mends}");
            }
            (_, breaker) => panic!("{id}: {breaker:?}"),
        }
    }
    // And trimmed, where a disk of it takes a discard and does not rotate:
    // `discard` among the first mount's options, broken by a remount without.
    let trimmed = expectations
        .iter()
        .find(|expectation| expectation.id == "storage:trimmed/data")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = inside(&trimmed.check) else {
        panic!("{:?}", trimmed.check);
    };
    assert!(argv[2].contains("findmnt -no OPTIONS '/srv'"), "{argv:?}");
    assert!(argv[2].contains("lsblk -dno DISC-MAX"), "{argv:?}");
    // A pool no device carries is not one trimmed: a failure, which an
    // installation whose pool the installer makes says is not built.
    assert!(argv[2].contains("no device carries the pool"), "{argv:?}");
    assert!(
        matches!(&trimmed.breaker, Breaker::Commands { breaks, .. } if breaks.contains("remount,nodiscard"))
    );
}

#[test]
fn encryption_is_claimed_in_both_directions() {
    // Each device carrying the label asked about itself, as a yes or no, and
    // no device at all a failure: with nothing named, `lsblk` lists every
    // device there is.
    // The quote before it, so that `= crypt` is not found inside `!= crypt`.
    for (encrypted, comparison) in [(true, "\" = crypt"), (false, "\" != crypt")] {
        let source = format!(
            "name: gw\nstorage:\n  pools:\n    - name: data\n      disks: 2\n      encrypted: {encrypted}\n      subvolumes:\n        - name: srv\n          path: /srv\n"
        );
        let claim = derive(&config(&source))
            .into_iter()
            .find(|expectation| expectation.id == "storage:encrypted/data")
            .expect("the encryption claim");
        let Check::CommandSucceeds { argv } = inside(&claim.check) else {
            panic!("a yes or no: {:?}", claim.check);
        };
        let script = argv.last().expect("a script");
        assert!(
            script.contains(comparison),
            "for encrypted: {encrypted}: {script}"
        );
        assert!(script.contains("[ -n \"$devices\" ]"), "{script}");
    }
}

#[test]
fn a_subvolume_claims_both_its_filesystem_and_its_identity() {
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
    assert!(
        expectations
            .iter()
            .any(|expectation| expectation.id == "storage:mounted/var/lib/postgresql")
    );
    let subvol = expectations
        .iter()
        .find(|expectation| expectation.id == "storage:subvol/var/lib/postgresql")
        .expect("the subvolume claim");
    // One mount option matched whole: "subvol=/postgres" is inside
    // "subvol=/postgres_old", and mounting the wrong subvolume is silent. Of
    // the filesystem seen there, mounted last: one laid over the subvolume
    // hides it.
    assert_eq!(
        inside(&subvol.check),
        &Check::CommandSucceeds {
            argv: argv(&[
                "sh",
                "-c",
                "findmnt --noheadings --output OPTIONS --mountpoint '/var/lib/postgresql' | tail \
                 -n 1 | tr , '\\n' | grep -qx 'subvol=/postgres'",
            ]),
        }
    );
}

#[test]
fn the_declared_disk_count_is_claimed() {
    let expectations = derive(&config(indoc! {"
        name: gw
        storage:
          pools:
            - name: data
              disks: 4
              subvolumes:
                - name: srv
                  path: /srv
    "}));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "storage:disks/data")
        .expect("the disk-count claim");
    // At least four, as a number: the pool needs four and may be given more,
    // and one disk is not found in "Total devices 10".
    let Check::CommandSucceeds { argv } = inside(&claim.check) else {
        panic!("expected a yes or no: {:?}", claim.check);
    };
    let script = argv.last().expect("a script");
    assert!(script.contains("btrfs filesystem show 'data'"), "{script}");
    assert!(script.ends_with("\" -ge 4"), "{script}");
}

#[test]
fn an_installation_s_pool_is_the_installer_s_to_make_and_its_claims_say_so() {
    // The pool's own claims, the journal's on it and PostgreSQL's, which
    // keeps its databases there: not built where they do not hold, as the
    // installer that makes the pool is not.
    let source = indoc! {"
        name: gw
        target: installation
        storage:
          pools:
            - name: data
              disks: 1
              enforce_integrity: false
              subvolumes:
                - name: srv
                  path: /srv
        postgres:
          databases:
            - name: notes
    "};
    let claims = derive(&config(source));
    let pooled: Vec<&atomos_config::expectations::Expectation> = claims
        .iter()
        .filter(|claim| {
            ["storage:", "journal:kept", "postgres:"]
                .iter()
                .any(|start| claim.id.starts_with(start))
                || claim.id == "hardening:running/atomos-postgresql.service"
        })
        .collect();
    assert!(pooled.len() >= 11, "{pooled:?}");
    for claim in &pooled {
        assert!(
            matches!(&claim.check, Check::Unbuilt { why, .. } if why.contains("installer")),
            "{} is asked as if the pool were made",
            claim.id
        );
    }
    // A virtual machine's pool the build makes, on its disk: asked as it is.
    let vm = derive(&config(&format!(
        "{}vm:\n  pools:\n    - pool: data\n      size: 8GiB\n",
        source.replace("target: installation", "target: vm")
    )));
    assert!(
        vm.iter()
            .filter(|claim| ["storage:", "postgres:"]
                .iter()
                .any(|start| claim.id.starts_with(start)))
            .all(|claim| !matches!(claim.check, Check::Unbuilt { .. }))
    );
}

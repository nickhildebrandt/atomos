// SPDX-License-Identifier: Apache-2.0

//! Pools against their disks, their names and their mount points.

use indoc::indoc;

use super::{VM, accepts, accepts_on, gateway, pool};
use crate::common::refusals::{expect_contradiction, expect_contradiction_on};

#[test]
fn integrity_enforcement_against_one_disk_is_the_canonical_contradiction() {
    // btrfs detects a checksum error on one disk and cannot repair it:
    // repair needs a second good copy.
    let c = expect_contradiction(&pool(indoc! {"
            - name: data
              disks: 1
              datasets:
                - name: srv
                  path: /srv
    "}));
    assert_eq!(c.primary.field, "pools.disks");
    assert!(c.related.is_empty(), "nothing was written to point at: {c}");
    assert!(
        c.remedy.contains("on by default"),
        "a default-derived failure must say the setting was not written: {}",
        c.remedy
    );
}

#[test]
fn opting_out_of_integrity_explicitly_is_accepted() {
    // §12: the safe setting is the default, the unsafe one is named.
    accepts(&pool(indoc! {"
            - name: data
              disks: 1
              mirrored: false
              datasets:
                - name: srv
                  path: /srv
    "}));
}

#[test]
fn integrity_declared_against_one_disk_names_both_lines() {
    let c = expect_contradiction(&pool(indoc! {"
            - name: data
              disks: 1
              mirrored: true
              datasets:
                - name: srv
                  path: /srv
    "}));
    assert_eq!(c.related.len(), 1, "the declaration has a line to point at");
    assert_eq!(c.related[0].field, "pools.mirrored");
    assert!(c.remedy.contains("two disks"), "{}", c.remedy);
}

#[test]
fn integrity_on_a_virtual_machine_is_not_told_to_add_a_disk() {
    // A virtual machine refuses a pool on two disks, so that remedy would lead
    // straight into the next refusal.
    for integrity in ["    mirrored: true\n", ""] {
        let c = expect_contradiction(&VM.replace("    mirrored: false\n", integrity));
        assert_eq!(c.primary.field, "pools.disks");
        assert!(!c.remedy.contains("two disks"), "{}", c.remedy);
        assert!(c.remedy.contains("mirrored: false"), "{}", c.remedy);
    }
}

/// Verifies: S-NAME-3.
#[test]
fn two_pools_under_one_name_are_rejected() {
    let c = expect_contradiction(&pool(indoc! {"
            - name: data
              disks: 2
              datasets:
                - name: a
                  path: /srv/a
            - name: data
              disks: 2
              datasets:
                - name: b
                  path: /srv/b
    "}));
    assert_eq!(c.primary.field, "pools.name");
    assert_eq!(c.related.len(), 1);
}

#[test]
fn one_pool_cannot_declare_a_dataset_name_twice() {
    let c = expect_contradiction(&pool(indoc! {"
            - name: data
              disks: 2
              datasets:
                - name: srv
                  path: /srv
                - name: srv
                  path: /home
    "}));
    assert_eq!(c.primary.field, "pools.datasets.name");
}

#[test]
fn two_datasets_cannot_share_a_mount_point() {
    let c = expect_contradiction(&pool(indoc! {"
            - name: data
              disks: 2
              datasets:
                - name: a
                  path: /srv
                - name: b
                  path: /srv
    "}));
    assert!(c.problem.contains("both mounted at /srv"), "{}", c.problem);
    assert!(c.remedy.contains("hides the first"), "{}", c.remedy);
}

#[test]
fn nesting_within_one_pool_is_fine_and_across_pools_is_not() {
    // One pool mounts or does not as a unit, so nesting inside it is safe.
    accepts(&pool(indoc! {"
            - name: data
              disks: 2
              datasets:
                - name: srv
                  path: /srv
                - name: archive
                  path: /srv/archive
    "}));

    // Across pools, the inner mount silently becomes an empty directory
    // whenever the outer pool is missing.
    let c = expect_contradiction(&pool(indoc! {"
            - name: system
              disks: 2
              datasets:
                - name: srv
                  path: /srv
            - name: backup
              disks: 2
              datasets:
                - name: archive
                  path: /srv/archive
    "}));
    assert!(c.problem.contains("different pools"), "{}", c.problem);
    assert!(c.remedy.contains("empty directory"), "{}", c.remedy);
}

#[test]
fn data_cannot_be_mounted_over_a_path_the_image_owns() {
    // /var and /var/lib hold the image's own state beside room for data, and
    // a mount at either hides dpkg's database: every package's record, and
    // every claim about one.
    for mount in [
        "/usr",
        "/usr/local",
        "/etc",
        "/boot",
        "/",
        "/var",
        "/var/lib",
        "/var/lib/dpkg",
        "/var/lib/dpkg/info",
    ] {
        let c = expect_contradiction(&pool(&format!(
            "- name: data\n  disks: 2\n  datasets:\n    - name: d\n      path: {mount}\n"
        )));
        assert!(
            c.remedy.contains("hides the running system"),
            "for {mount}: {}",
            c.remedy
        );
        // And it says where that system is (decision 0061): on its slot,
        // read through dm-verity -- the remedy a person acts on describes
        // the machine they have.
        assert!(
            c.remedy.contains("image on its slot") && c.remedy.contains("dm-verity"),
            "for {mount}: {}",
            c.remedy
        );
    }
}

#[test]
fn a_pool_that_is_never_mounted_is_rejected() {
    let c = expect_contradiction(&pool("- name: data\n  disks: 2\n"));
    assert!(c.problem.contains("never mounted"), "{}", c.problem);
    assert!(c.remedy.contains("claim disks"), "{}", c.remedy);
}

#[test]
fn the_first_pool_of_a_machine_that_keeps_state_is_mounted_by_its_places() {
    // Decision 0094: a router's leases and threat zones are each a dataset
    // of their own on the first pool, which needs no dataset of its own to
    // be used -- and a second pool with none is used by nothing still.
    let router = |pools: &str| {
        format!(
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    \
             role: provider\n  - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
             pools:\n{pools}"
        )
    };
    let first = "  - name: state\n    disks: 2\n";
    let config = accepts_on(&gateway(20), &router(first));
    assert_eq!(
        config.state_holder().map(|pool| pool.name.value.as_str()),
        Some("state")
    );
    let c = expect_contradiction_on(
        &gateway(20),
        &router(&format!("{first}  - name: extra\n    disks: 2\n")),
    );
    assert!(
        c.problem.contains("\"extra\" is never mounted"),
        "{}",
        c.problem
    );
    assert!(c.remedy.contains("holds: [state]"), "{}", c.remedy);
}

#[test]
fn a_realistic_two_pool_layout_is_accepted() {
    // The encrypted pool's key is the vault's (decision 0054).
    accepts(&format!(
        "{}vault:\n  unlock: passphrase\n",
        pool(indoc! {"
            - name: system
              disks: 2
              datasets:
                - name: www
                  path: /var/www
                - name: srv
                  path: /srv
            - name: backup
              disks: 2
              encrypted: true
              datasets:
                - name: archive
                  path: /var/backups
    "})
    ));
}

#[test]
fn a_pool_is_not_named_as_zfs_names_a_kind_of_device() {
    // `zpool create` reads these as a pool's layout, or refuses them.
    for (name, why) in [
        ("mirror", "begins with \"mirror\""),
        ("mirrored", "begins with \"mirror\""),
        ("raidz2", "begins with \"raidz\""),
        ("draid", "begins with \"draid\""),
        ("spares", "begins with \"spare\""),
        ("log", "a pool's log"),
        ("c0", "Solaris disk's"),
        ("c1t0", "Solaris disk's"),
    ] {
        let refused = crate::common::refusals::expect_invalid(&pool(&format!(
            "- name: {name}\n  disks: 1\n  mirrored: false\n  datasets:\n    \
             - name: srv\n      path: /srv\n"
        )));
        assert_eq!(refused.field, "pools.name", "{name}");
        assert!(refused.problem.contains(why), "{name}: {}", refused.problem);
    }
    // A name that only resembles one is a name.
    for name in ["logs", "cache", "c", "data"] {
        accepts(&pool(&format!(
            "- name: {name}\n  disks: 1\n  mirrored: false\n  datasets:\n    \
             - name: srv\n      path: /srv\n"
        )));
    }
}

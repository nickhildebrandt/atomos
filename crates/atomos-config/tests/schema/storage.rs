// SPDX-License-Identifier: Apache-2.0

//! The pools a file declares: disks, mount points and names.

use super::expect_invalid_body;

#[test]
fn a_pool_has_one_disk_at_least_and_not_more_than_a_machine_has() {
    let pool = |disks: u32| {
        expect_invalid_body(&format!(
            "storage:\n  pools:\n    - name: data\n      disks: {disks}\n      \
             enforce_integrity: false\n"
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

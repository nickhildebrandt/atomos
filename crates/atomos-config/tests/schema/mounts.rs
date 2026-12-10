// SPDX-License-Identifier: Apache-2.0

//! Mounts (Q-114): a filesystem by its UUID or label, at a point a unit
//! can say.

use atomos_config::read;

use super::{expect_invalid_body, with_preamble};

#[test]
fn a_filesystem_is_mounted_by_its_uuid_or_its_label() {
    let config = read(
        "test.yaml",
        &with_preamble(
            "mounts:\n  - path: /srv/cache\n    uuid: 0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b\n  \
             - path: /mnt/scratch\n    label: scratch\n    subvolume: data/builds\n",
        ),
    )
    .expect("two mounts");
    assert_eq!(
        config.mounts[0].device().as_deref(),
        Some("/dev/disk/by-uuid/0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b")
    );
    assert_eq!(
        config.mounts[1].device().as_deref(),
        Some("/dev/disk/by-label/scratch")
    );
}

#[test]
fn a_mount_names_its_filesystem_once_and_by_a_name_udev_links_as_it_is() {
    for (body, field) in [
        (
            "mounts:\n  - path: /srv\n    uuid: 0e5c1d2b\n    label: scratch\n",
            "mounts.label",
        ),
        ("mounts:\n  - path: /srv\n", "mounts.path"),
        (
            "mounts:\n  - path: /srv\n    uuid: not-a-uuid\n",
            "mounts.uuid",
        ),
        (
            "mounts:\n  - path: /srv\n    label: \"my disk\"\n",
            "mounts.label",
        ),
        (
            "mounts:\n  - path: /srv\n    label: scratch\n    subvolume: /builds\n",
            "mounts.subvolume",
        ),
        (
            "mounts:\n  - path: srv\n    label: scratch\n",
            "mounts.path",
        ),
    ] {
        let refused = expect_invalid_body(body);
        assert_eq!(refused.field, field, "{body}");
    }
}

#[test]
fn a_mount_point_is_one_a_unit_can_say() {
    for body in [
        "mounts:\n  - path: \"/srv/50%\"\n    label: scratch\n",
        "mounts:\n  - path: \"/srv/a\\\\\"\n    label: scratch\n",
        "storage:\n  pools:\n    - name: data\n      disks: 1\n      enforce_integrity: false\n      \
         subvolumes:\n        - name: srv\n          path: \"/srv/50%\"\n",
    ] {
        let refused = expect_invalid_body(body);
        assert!(
            refused.problem.contains("cannot say"),
            "{body}: {}",
            refused.problem
        );
    }
}

#[test]
fn a_mount_point_and_a_label_are_short_enough_to_name_their_units_after() {
    // A unit is named after its path, every hyphen four characters of the 255
    // a file's name may have: 124 characters of path are a 279-character name,
    // which the build could not write. A label is named in its device's unit.
    let deep = format!("/srv{}", "/a-b-c-d-e-f".repeat(10));
    let hyphens = "a-".repeat(60);
    for (body, field) in [
        (
            format!("mounts:\n  - path: {deep}\n    label: scratch\n"),
            "mounts.path",
        ),
        (
            format!(
                "storage:\n  pools:\n    - name: data\n      disks: 1\n      \
                 enforce_integrity: false\n      subvolumes:\n        - name: srv\n          \
                 path: {deep}\n"
            ),
            "storage.pools.subvolumes.path",
        ),
        (
            format!("mounts:\n  - path: /srv/cache\n    label: {hyphens}x\n"),
            "mounts.label",
        ),
    ] {
        assert_eq!(expect_invalid_body(&body).field, field, "{body}");
    }
    // And one that fits is a mount like any other.
    let fits = format!("/srv{}", "/a-b-c".repeat(5));
    read(
        "test.yaml",
        &with_preamble(&format!("mounts:\n  - path: {fits}\n    label: scratch\n")),
    )
    .expect("a mount whose unit can be named");
}

// SPDX-License-Identifier: Apache-2.0

//! Mounts (Q-114) against the paths the image owns and the files copied
//! under them.

use super::accepts;
use crate::common::refusals::expect_contradiction;

#[test]
fn a_mount_over_a_path_the_image_owns_is_refused() {
    for at in ["/usr", "/etc/ssl", "/", "/var", "/var/lib", "/var/lib/dpkg"] {
        let refused =
            expect_contradiction(&format!("mounts:\n  - path: {at}\n    label: scratch\n"));
        assert!(
            refused.problem.contains("is mounted over"),
            "{at}: {}",
            refused.problem
        );
    }
    // Below /var/lib is a place for data, and so is a name that only starts
    // like one of the image's.
    for at in [
        "/srv/cache",
        "/var/lib/builds",
        "/var/log",
        "/usrdata",
        "/var/lib/dpkgs",
    ] {
        accepts(&format!("mounts:\n  - path: {at}\n    label: scratch\n"));
    }
}

#[test]
fn one_path_is_one_mount_whatever_mounts_it() {
    let twice = expect_contradiction(
        "mounts:\n  - path: /srv\n    label: one\n  - path: /srv\n    \
         label: two\n",
    );
    assert!(
        twice
            .problem
            .contains("two filesystems are mounted at /srv"),
        "{}",
        twice.problem
    );
    let with_a_pool = expect_contradiction(concat!(
        "pools:\n",
        "  - name: data\n",
        "    disks: 1\n",
        "    mirrored: false\n",
        "    datasets:\n",
        "      - name: srv\n",
        "        path: /srv\n",
        "mounts:\n",
        "  - path: /srv\n",
        "    label: scratch\n",
    ));
    assert!(
        with_a_pool.related[0]
            .note
            .contains("the dataset srv of the pool data"),
        "{:?}",
        with_a_pool.related
    );
}

#[test]
fn a_file_copied_where_a_mount_covers_it_is_refused() {
    let refused = expect_contradiction(concat!(
        "files:\n",
        "  - from: ./motd\n",
        "    to: /srv/cache/motd\n",
        "mounts:\n",
        "  - path: /srv/cache\n",
        "    uuid: 0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b\n",
    ));
    assert!(
        refused.problem.contains("covered by a mount"),
        "{}",
        refused.problem
    );
    assert!(
        refused.related[0].note.contains("the filesystem 0e5c1d2b"),
        "{:?}",
        refused.related
    );
    // A path that only begins with the mount's name is beside it, not in it.
    accepts(concat!(
        "files:\n",
        "  - from: ./motd\n",
        "    to: /srv/cache-old/motd\n",
        "mounts:\n",
        "  - path: /srv/cache\n",
        "    uuid: 0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b\n",
    ));
}

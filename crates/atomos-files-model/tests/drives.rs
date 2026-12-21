// SPDX-License-Identifier: GPL-3.0-or-later

//! The drives the sidebar lists, from mount tables as the kernel writes
//! them: the places udisks mounts in, a person's own below home, and what
//! is never shown.

use std::path::{Path, PathBuf};

use atomos_files_model::drives::{self, Drive};

/// A mount table line: `mount_id parent major:minor root point options -
/// kind source super-options`.
fn line(point: &str, kind: &str) -> String {
    format!("36 35 8:1 / {point} rw,relatime shared:1 - {kind} /dev/sdb1 rw\n")
}

/// The drives a table of `points` (each with its file system) shows to
/// `user`, at home in `/home/user`.
fn shown(points: &[(&str, &str)], user: &str) -> Vec<Drive> {
    let table: String = points
        .iter()
        .map(|(point, kind)| line(point, kind))
        .collect();
    let mounts = atomos_mounts::read(table.as_bytes())
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    drives::shown(&mounts, user, Path::new("/home/user"))
}

/// A drive named `name` at `root`.
fn drive(name: &str, root: &str) -> Drive {
    Drive {
        name: name.to_owned(),
        root: PathBuf::from(root),
    }
}

#[test]
fn the_places_udisks_mounts_in_are_shown() {
    assert_eq!(
        shown(
            &[
                ("/media/STICK", "vfat"),
                ("/media/user/CARD", "exfat"),
                ("/run/media/user/DISK", "ext4"),
                ("/home/user/mnt/share", "nfs4"),
            ],
            "user"
        ),
        [
            drive("STICK", "/media/STICK"),
            drive("CARD", "/media/user/CARD"),
            drive("DISK", "/run/media/user/DISK"),
            drive("share", "/home/user/mnt/share"),
        ]
    );
}

#[test]
fn another_person_s_and_the_system_s_mounts_are_not_shown() {
    assert_eq!(
        shown(
            &[
                ("/", "btrfs"),
                ("/media/other/CARD", "vfat"),
                ("/media/user/deeper/CARD", "vfat"),
                ("/run/media/other/DISK", "ext4"),
                ("/run/media/user/a/b", "ext4"),
                ("/home/user", "zfs"),
                ("/home/user/.cache/doc", "overlay"),
                (
                    "/home/user/.local/share/containers/storage/overlay/0f1e/merged",
                    "fuse.fuse-overlayfs",
                ),
                ("/media/.hidden", "vfat"),
                ("/media/user/.snapshot", "ext4"),
                ("/proc", "proc"),
                ("/media", "tmpfs"),
            ],
            "user"
        ),
        Vec::<Drive>::new()
    );
}

#[test]
fn a_place_mounted_twice_is_listed_once_where_last_mounted() {
    assert_eq!(
        shown(
            &[
                ("/media/STICK", "vfat"),
                ("/media/OTHER", "vfat"),
                ("/media/STICK", "exfat"),
            ],
            "user"
        ),
        [
            drive("OTHER", "/media/OTHER"),
            drive("STICK", "/media/STICK")
        ]
    );
}

#[test]
fn every_system_kind_is_left_out() {
    for kind in drives::SYSTEM_KINDS {
        assert_eq!(
            shown(&[("/media/STICK", kind)], "user"),
            Vec::<Drive>::new(),
            "{kind}"
        );
    }
}

#[test]
fn a_table_is_read_from_its_file_and_a_failure_is_said() {
    let folder =
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let table = folder.path().join("mountinfo");
    std::fs::write(
        &table,
        "36 35 8:1 / /media/stick rw,relatime shared:1 - vfat /dev/sdb1 rw\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let found = drives::listed(&table, "person", Path::new("/home/person"))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(
        found,
        [Drive {
            name: "stick".to_owned(),
            root: PathBuf::from("/media/stick"),
        }]
    );
    let missing = drives::listed(
        &folder.path().join("absent"),
        "person",
        Path::new("/home/person"),
    );
    assert!(
        matches!(missing, Err(atomos_mounts::Error::Unreadable { .. })),
        "{missing:?}"
    );
    std::fs::write(&table, "no mount table\n")
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let malformed = drives::listed(&table, "person", Path::new("/home/person"));
    assert!(
        matches!(malformed, Err(atomos_mounts::Error::Malformed { .. })),
        "{malformed:?}"
    );
    let own = drives::listed(
        Path::new(drives::MOUNT_TABLE),
        "nobody-of-this-machine",
        Path::new("/nonexistent-home"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert!(own.iter().all(|drive| !drive.root.starts_with("/proc")));
}

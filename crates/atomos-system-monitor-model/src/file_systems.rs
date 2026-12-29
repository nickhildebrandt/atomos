// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/disks.c`; ported to Rust, read from the kernel's mount
//! table, an unreadable mount passed over and a file system at several places listed once.
//!
//! The File Systems page: each mounted file system that holds a person's
//! data, with its size and what is free (upstream's `src/disks.c`).
//!
//! Upstream lists libgtop's mount list, which leaves out the kernel's
//! pseudo file systems, and passes over a mount of no blocks. Here the
//! same is decided from the kernel's mount table ([`atomos_mounts`]) and
//! `statvfs(3)`, and two more are left out:
//!
//! - a mount whose usage cannot be read -- a FUSE mount another user's, a
//!   portal's `/run/user/<uid>/doc` -- passed over without a word, where
//!   libgtop wrote a warning to the terminal for each (upstream's #342);
//! - a file system mounted at several places -- a bind mount, a second
//!   subvolume of one Btrfs -- listed once, at its first place in the
//!   order of places, since its size and free space are the same numbers
//!   at each.
//!
//! Where a person asks for every file system (upstream's `show-all-fs`),
//! the pseudo file systems, those of no blocks and the places a file
//! system is mounted again are listed too; one whose usage cannot be read
//! still is not, having nothing to show.

use std::path::{Path, PathBuf};

use atomos_mounts::Mount;

/// One file system's row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSystem {
    /// Its source: the device or the dataset (`/dev/nvme0n1p2`,
    /// `rpool/home`), made text lossily, as it is shown.
    pub device: String,
    /// Where it is mounted.
    pub directory: PathBuf,
    /// Its type: `ext4`, `btrfs`, `zfs`, `vfat`.
    pub kind: String,
    /// Its size, in bytes.
    pub total: u64,
    /// The bytes free, those kept for root among them.
    pub free: u64,
    /// The bytes an unprivileged user may still write.
    pub available: u64,
    /// The bytes in use: the size less the bytes free, those kept for
    /// root among them.
    pub used: u64,
}

impl FileSystem {
    /// How full it is, as upstream's `fsusage_stats` reckons it: the bytes
    /// used over those used and available to a user, so that a file system
    /// whose root's reserve is all that is left reads full.
    #[must_use]
    pub fn fraction(&self) -> f64 {
        crate::ratio::fraction(self.used, self.used.saturating_add(self.available))
    }
}

/// A file system's usage, as `statvfs(3)` gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Usage {
    /// The size of the unit the counts are in (`f_frsize`).
    pub block: u64,
    /// Its size, in units.
    pub blocks: u64,
    /// The units free.
    pub free: u64,
    /// The units free to an unprivileged user.
    pub available: u64,
}

/// The kernel's file systems that hold no data a person keeps, which
/// upstream does not list either.
const PSEUDO: [&str; 24] = [
    "autofs",
    "binfmt_misc",
    "bpf",
    "cgroup",
    "cgroup2",
    "configfs",
    "debugfs",
    "devpts",
    "devtmpfs",
    "efivarfs",
    "fusectl",
    "fuse.gvfsd-fuse",
    "fuse.portal",
    "hugetlbfs",
    "mqueue",
    "nsfs",
    "proc",
    "pstore",
    "ramfs",
    "rpc_pipefs",
    "securityfs",
    "sysfs",
    "tmpfs",
    "tracefs",
];

/// The rows of `mounts`, in the order of their places, each with its usage
/// as `usage` reads it at its place; every file system whose usage can be
/// read where `all` asks, else those that hold data, once each.
pub(crate) fn listed(
    mounts: &[Mount],
    all: bool,
    mut usage: impl FnMut(&Path) -> Option<Usage>,
) -> Vec<FileSystem> {
    let mut sorted: Vec<&Mount> = mounts
        .iter()
        .filter(|mount| all || !PSEUDO.contains(&mount.kind.as_str()))
        .collect();
    sorted.sort_by(|one, other| one.point.cmp(&other.point));
    let mut seen: Vec<&str> = Vec::new();
    let mut listed = Vec::new();
    for mount in sorted {
        if !all && seen.contains(&mount.device.as_str()) {
            continue;
        }
        let Some(usage) = usage(&mount.point).filter(|usage| all || usage.blocks > 0) else {
            continue;
        };
        seen.push(&mount.device);
        let bytes = |units: u64| units.saturating_mul(usage.block);
        let total = bytes(usage.blocks);
        listed.push(FileSystem {
            device: mount.source.to_string_lossy().into_owned(),
            directory: mount.point.clone(),
            kind: mount.kind.clone(),
            total,
            free: bytes(usage.free),
            available: bytes(usage.available),
            used: total.saturating_sub(bytes(usage.free)),
        });
    }
    listed
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_mounts::Mount;
    use proptest::prelude::{prop_assert_eq, proptest};
    use proptest::sample::subsequence;
    use proptest::strategy::Strategy as _;

    use super::{FileSystem, Usage, listed};

    fn mount(device: &str, point: &str, kind: &str) -> Mount {
        Mount {
            id: 1,
            device: device.to_owned(),
            root: PathBuf::from("/"),
            point: PathBuf::from(point),
            options: Vec::new(),
            kind: kind.to_owned(),
            source: format!("/dev/{device}").into(),
            file_system_options: Vec::new(),
        }
    }

    fn usage(point: &Path) -> Option<Usage> {
        match point.to_str() {
            Some("/run/user/1000/doc") => None,
            Some("/empty") => Some(Usage {
                block: 4096,
                blocks: 0,
                free: 0,
                available: 0,
            }),
            _ => Some(Usage {
                block: 4096,
                blocks: 100,
                free: 40,
                available: 30,
            }),
        }
    }

    #[test]
    fn a_file_system_of_data_is_listed_once_with_its_space() {
        let mounts = [
            mount("259:2", "/home", "btrfs"),
            mount("0:22", "/proc", "proc"),
            mount("259:2", "/", "btrfs"),
            mount("0:50", "/run/user/1000/doc", "fuse.other"),
            mount("0:51", "/empty", "squashfs"),
            mount("0:30", "/run", "tmpfs"),
            mount("259:1", "/boot/efi", "vfat"),
        ];
        let every = listed(&mounts, true, usage);
        let places: Vec<&str> = every
            .iter()
            .filter_map(|row| row.directory.to_str())
            .collect();
        assert_eq!(
            places,
            ["/", "/boot/efi", "/empty", "/home", "/proc", "/run"]
        );
        let listed = listed(&mounts, false, usage);
        assert_eq!(
            listed,
            [
                FileSystem {
                    device: "/dev/259:2".to_owned(),
                    directory: PathBuf::from("/"),
                    kind: "btrfs".to_owned(),
                    total: 409_600,
                    free: 163_840,
                    available: 122_880,
                    used: 245_760,
                },
                FileSystem {
                    device: "/dev/259:1".to_owned(),
                    directory: PathBuf::from("/boot/efi"),
                    kind: "vfat".to_owned(),
                    total: 409_600,
                    free: 163_840,
                    available: 122_880,
                    used: 245_760,
                },
            ]
        );
        assert!((listed[0].fraction() - 60.0 / 90.0).abs() < 1e-9);
    }

    #[test]
    fn a_file_system_with_nothing_used_or_available_is_empty() {
        let mut row = listed(&[mount("8:1", "/srv", "ext4")], false, usage).remove(0);
        row.used = 0;
        row.available = 0;
        assert_eq!(row.fraction(), 0.0);
        row.used = 5;
        assert_eq!(row.fraction(), 1.0);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_rows_are_the_same_whatever_the_table_s_order(
            mounts in subsequence(
                vec![
                    mount("1:1", "/", "ext4"),
                    mount("1:2", "/srv", "xfs"),
                    mount("1:1", "/srv/bind", "ext4"),
                    mount("1:3", "/home", "zfs"),
                ],
                0..=4,
            ).prop_shuffle(),
        ) {
            let mut sorted = mounts.clone();
            sorted.sort_by(|one, other| one.point.cmp(&other.point));
            prop_assert_eq!(listed(&mounts, false, usage), listed(&sorted, false, usage));
            prop_assert_eq!(listed(&mounts, true, usage), listed(&sorted, true, usage));
        }
    }
}

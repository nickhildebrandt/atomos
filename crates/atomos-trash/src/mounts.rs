// SPDX-License-Identifier: Apache-2.0

//! Which mounted file systems are a person's disks, that may keep a trash at their top
//! directory (`$topdir/.Trash/$uid` or `$topdir/.Trash-$uid`).
//!
//! The decision reads only what the kernel says of a mount in `/proc/self/mountinfo`: the file
//! system's type (field 9) and the mount's own options (field 6). It never reads where a mount
//! lies: a place says nothing of what is stored there.

use atomos_mounts::Mount;

/// The per-mount option of a mount nothing can be written to: neither a trash directory nor an
/// information file can be made there, nor can a file be moved out of it.
const READ_ONLY: &str = "ro";

/// File systems made for Unix disks: they keep files on a device across boots, with numeric
/// owners, modes and the sticky bit, all that the specification's checks read.
const UNIX_DISKS: &[&str] = &[
    "bcachefs", "btrfs", "ext2", "ext3", "ext4", "f2fs", "jfs", "nilfs2", "xfs", "zfs",
];

/// File systems made for other systems' disks, mostly removable ones: they keep files across
/// boots, and one owner, the person who mounted them, stands for every file, so that a trash
/// at their top is that person's. `fuseblk` is such a file system on a block device served by a
/// program in user space (NTFS or exFAT drivers).
const FOREIGN_DISKS: &[&str] = &[
    "exfat", "fuseblk", "hfsplus", "msdos", "ntfs3", "udf", "vfat",
];

/// Network file systems whose files carry the numeric user identifiers of the machine's
/// people: `$uid` in a trash's name there names the right person, and trashing at the top
/// directory spares a copy of the file over the network into the home trash.
const SHARED_IDENTIFIERS: &[&str] = &["nfs", "nfs4"];

/// Whether `mount` is a person's disk: a file system a file of theirs may be on and whose top
/// directory may keep their trash.
///
/// It is where the file system's type is one of `UNIX_DISKS`, `FOREIGN_DISKS` or
/// `SHARED_IDENTIFIERS` and the mount's own options do not hold `ro`. Every other
/// type is not: memory (`tmpfs`, `ramfs`), gone at the next boot; the kernel's own (`proc`,
/// `sysfs`, `cgroup2`, ...), which keep no person's files; layered or image roots (`overlay`,
/// `squashfs`, `iso9660`, `erofs`); network shares without the machine's numeric user
/// identifiers (`cifs`, `smb3`, `fuse.sshfs`), which the specification leaves to the home
/// trash; and any type not named here, whose files then go to the home trash.
#[must_use]
pub fn may_keep_trash(mount: &Mount) -> bool {
    let writable = !mount.options.iter().any(|option| option == READ_ONLY);
    let kind = mount.kind.as_str();
    writable
        && [UNIX_DISKS, FOREIGN_DISKS, SHARED_IDENTIFIERS]
            .iter()
            .any(|kinds| kinds.contains(&kind))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use atomos_mounts::Mount;
    use proptest::prelude::*;

    use super::may_keep_trash;

    /// A mount of the file system type `kind` from `source` at `point` with the per-mount
    /// `options`, as one line of `/proc/self/mountinfo` reads.
    fn mount(kind: &str, source: &str, point: &str, options: &[&str]) -> Mount {
        Mount {
            id: 36,
            device: String::from("8:17"),
            root: PathBuf::from("/"),
            point: PathBuf::from(point),
            options: options.iter().map(|option| (*option).to_owned()).collect(),
            kind: kind.to_owned(),
            source: OsString::from(source),
            file_system_options: vec![String::from("rw")],
        }
    }

    /// Verifies: a writable Linux disk keeps a trash at its top, as section 5 allows: "It MAY
    /// also choose to provide trashing in the 'top directories' of some or all mounted
    /// resources." Technique: equivalence partitioning. Oracle: the specification's sentence
    /// and the kernel's man page, field (9) "filesystem type".
    #[test]
    fn a_writable_linux_disk_keeps_a_trash() {
        assert!(may_keep_trash(&mount(
            "ext4",
            "/dev/sdb1",
            "/mnt/data",
            &["rw", "relatime"]
        )));
    }

    /// Verifies: a removable stick keeps a trash at its top, as section 2 names the purpose:
    /// "This ability is important, at least, for shared network resources, removable devices,
    /// and in cases when different implementations are used on the same machine at different
    /// moments". Technique: equivalence partitioning. Oracle: the specification's sentence.
    #[test]
    fn a_removable_stick_keeps_a_trash() {
        let stick = mount(
            "vfat",
            "/dev/sdc1",
            "/media/ada/STICK",
            &["rw", "nosuid", "nodev"],
        );
        assert!(may_keep_trash(&stick));
    }

    /// Verifies: every disk file system on a device keeps a trash, as section 5 allows: "It
    /// MAY also choose to provide trashing in the 'top directories' of some or all mounted
    /// resources." Technique: equivalence partitioning. Oracle: the specification's sentence
    /// and the kernel's man page, field (9) "filesystem type".
    #[test]
    fn every_disk_file_system_keeps_a_trash() {
        for kind in ["exfat", "ntfs3", "btrfs", "xfs", "f2fs", "fuseblk"] {
            assert!(
                may_keep_trash(&mount(kind, "/dev/sdd1", "/mnt/disk", &["rw"])),
                "{kind}"
            );
        }
    }

    /// Verifies: a ZFS dataset, whose source is no device, keeps a trash, since the decision
    /// reads the type, field (9) of the man page, not field (10) "mount source:
    /// filesystem-specific information or 'none'". Technique: equivalence partitioning.
    /// Oracle: the kernel's man page.
    #[test]
    fn a_zfs_dataset_keeps_a_trash() {
        assert!(may_keep_trash(&mount(
            "zfs",
            "tank/home/ada",
            "/home/ada",
            &["rw"]
        )));
    }

    /// Verifies: memory keeps no trash, as section 2 says a deleted document "stays there at
    /// least for some time - until the can is manually or automatically cleaned", and memory
    /// is gone at the next boot. Technique: equivalence partitioning. Oracle: the
    /// specification's sentence.
    #[test]
    fn memory_keeps_no_trash() {
        for point in ["/dev/shm", "/tmp", "/run/user/1000"] {
            assert!(
                !may_keep_trash(&mount("tmpfs", "tmpfs", point, &["rw", "nosuid"])),
                "{point}"
            );
        }
        assert!(!may_keep_trash(&mount(
            "ramfs",
            "none",
            "/mnt/ram",
            &["rw"]
        )));
    }

    /// Verifies: the kernel's own file systems keep no trash, since section 4 defines a trash
    /// as "the storage of files that were trashed ('deleted') by the user", and these hold no
    /// file of a person. Technique: equivalence partitioning. Oracle: the specification's
    /// sentence and the kernel's man page, field (9) "filesystem type".
    #[test]
    fn the_kernels_own_file_systems_keep_no_trash() {
        let kinds = [
            "proc",
            "sysfs",
            "devtmpfs",
            "devpts",
            "cgroup",
            "cgroup2",
            "mqueue",
            "debugfs",
            "tracefs",
            "securityfs",
            "pstore",
            "bpf",
            "configfs",
            "fusectl",
            "hugetlbfs",
            "autofs",
            "binfmt_misc",
            "efivarfs",
            "ramfs",
            "nsfs",
            "rpc_pipefs",
        ];
        for kind in kinds {
            assert!(
                !may_keep_trash(&mount(kind, "none", "/sys/x", &["rw"])),
                "{kind}"
            );
        }
    }

    /// Verifies: a layered root keeps no trash, since it is no disk but layers over an image,
    /// its writable layer dropped with its container, while section 4 defines "Top directory ,
    /// $topdir - the directory where a file system is mounted." Technique: equivalence
    /// partitioning. Oracle: the specification's sentence.
    #[test]
    fn a_layered_root_keeps_no_trash() {
        assert!(!may_keep_trash(&mount(
            "overlay",
            "overlay",
            "/",
            &["rw", "relatime"]
        )));
    }

    /// Verifies: nothing that cannot be written keeps a trash, since section 5 says "When
    /// trashing a file, if an $topdir/.Trash-$uid directory does not exist, the implementation
    /// MUST immediately create it". Technique: equivalence partitioning. Oracle: the
    /// specification's sentence and the kernel's man page, field (6) "mount options: per-mount
    /// options".
    #[test]
    fn nothing_read_only_keeps_a_trash() {
        assert!(!may_keep_trash(&mount(
            "squashfs",
            "/dev/loop0",
            "/snap/core",
            &["ro"]
        )));
        assert!(!may_keep_trash(&mount(
            "iso9660",
            "/dev/sr0",
            "/media/ada/CD",
            &["ro"]
        )));
        assert!(!may_keep_trash(&mount(
            "ext4",
            "/dev/sdb1",
            "/mnt/data",
            &["ro", "relatime"]
        )));
        assert!(!may_keep_trash(&mount(
            "vfat",
            "/dev/sdc1",
            "/media/s",
            &["nosuid", "ro"]
        )));
    }

    /// Verifies: an option only spelled with the letters of `ro` does not make a mount read
    /// only, since field (6) holds "per-mount options" each whole. Technique: error guessing.
    /// Oracle: the kernel's man page.
    #[test]
    fn only_the_whole_option_ro_is_read_only() {
        let options = ["rw", "relatime", "errors=remount-ro", "rootcontext=x"];
        assert!(may_keep_trash(&mount(
            "ext4",
            "/dev/sdb1",
            "/mnt/data",
            &options
        )));
    }

    /// Verifies: NFS keeps a trash, its files carrying the machine's numeric user identifiers
    /// that section 3 requires: "A multi-user environment, where users have specific numeric
    /// identifiers, is essential for this Specification." Technique: equivalence partitioning.
    /// Oracle: the specification's sentence.
    #[test]
    fn nfs_keeps_a_trash() {
        assert!(may_keep_trash(&mount(
            "nfs",
            "server:/export",
            "/net/export",
            &["rw"]
        )));
        assert!(may_keep_trash(&mount(
            "nfs4",
            "server:/",
            "/net/server",
            &["rw"]
        )));
    }

    /// Verifies: CIFS and SSH shares keep no trash, as section 9 says: "In systems implementing
    /// this specification, trashing of files from such machines is to be done only to the
    /// user's home trash directory (if at all)." Technique: equivalence partitioning. Oracle:
    /// the specification's sentence and the man page's "type[.subtype]".
    #[test]
    fn shares_without_numeric_identifiers_keep_no_trash() {
        for kind in ["cifs", "smb3", "fuse.sshfs"] {
            assert!(
                !may_keep_trash(&mount(kind, "//server/share", "/mnt/s", &["rw"])),
                "{kind}"
            );
        }
    }

    /// Verifies: the root file system is decided as any other, as section 4 says "'/' is the
    /// top directory for the root file system"; where a person may not write there, section 5's
    /// fallback applies. Technique: equivalence partitioning. Oracle: the specification's
    /// sentence.
    #[test]
    fn the_root_file_system_is_decided_as_any_other() {
        assert!(may_keep_trash(&mount(
            "ext4",
            "/dev/nvme0n1p2",
            "/",
            &["rw", "relatime"]
        )));
        assert!(!may_keep_trash(&mount(
            "ext4",
            "/dev/nvme0n1p2",
            "/",
            &["ro", "relatime"]
        )));
    }

    /// Verifies: a type not named keeps no trash, its files left to the home trash that
    /// section 5 calls "a 'failsafe' method: trashing works for all file locations".
    /// Technique: error guessing. Oracle: the specification's sentence.
    #[test]
    fn a_type_not_named_keeps_no_trash() {
        for kind in ["9p", "virtiofs", "fuse.portal", "ceph", ""] {
            assert!(
                !may_keep_trash(&mount(kind, "none", "/mnt/x", &["rw"])),
                "{kind}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: no mount whose options hold `ro` keeps a trash, whatever its type, since
        /// section 5 says the implementation "MUST immediately create it". Technique:
        /// property-based testing. Oracle: the specification's sentence and the kernel's man
        /// page, field (6) "per-mount options".
        #[test]
        fn no_read_only_mount_keeps_a_trash(
            kind in "[a-z0-9_.]{0,12}|ext4|btrfs|vfat|zfs|nfs",
            options in proptest::collection::vec("[a-z]{1,8}", 0..4),
            place in 0_usize..4,
        ) {
            let mut options = options;
            options.insert(place.min(options.len()), String::from("ro"));
            let options: Vec<&str> = options.iter().map(String::as_str).collect();
            prop_assert!(!may_keep_trash(&mount(&kind, "/dev/sdb1", "/mnt/data", &options)));
        }
    }
}

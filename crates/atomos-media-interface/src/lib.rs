// SPDX-License-Identifier: Apache-2.0

//! What the media service -- `atomos-hotplug`'s duty that mounts a
//! person's stick or card for the person at the seat's active session
//! (D-20261223-1107, D-20261223-0640-5) -- and the build that sets it up,
//! `atomos-config`'s claims, share: its name and object on the system bus,
//! where a person's media are mounted, and the one table of the file systems
//! it mounts ([`FILE_SYSTEMS`]); and the requests the service sends its
//! mounter, the one of its two processes that mounts, and their answers
//! ([`protocol`]). Here, so that no crate links the program's library for
//! them (CONTRIBUTING §5d rule 4, C-DEPS-3).
//!
//! **Only the owner's file systems, each by its kernel's name.** A medium
//! is mounted only where the type libblkid found on it (udev's
//! `ID_FS_TYPE`) is a signature of the table, and then as the kernel's type
//! the table names, with the table's options -- never as a type the kernel
//! finds for itself, so that a stranger's bytes never choose which of the
//! kernel's parsers reads them. The owner's list is Q-636 as amended by
//! D-20261223-0532-2 and D-20261227-1338-2: XFS, ext4, Btrfs, NTFS through
//! ntfs3, exFAT, FAT, UDF and ISO 9660; F2FS is out. NTFS is read alone
//! (D-20261223-0532-2), and UDF is read alone and mounted only by the
//! person's act, never by the service on its own (Q-636,
//! REQ-PERIPHERAL-89).
//!
//! **Every mount** is `nosuid,nodev,noexec,nosymfollow` ([`FLAGS`]), and
//! read-only where the table says. A file system without Unix owners --
//! FAT, exFAT, NTFS, UDF, ISO 9660 -- is mounted with the person's user and
//! group as its files' owners ([`Owners::Person`]); ext4, Btrfs and XFS
//! keep the owners the medium holds ([`Owners::Medium`]), as GNOME's
//! stack does: udisks mounts with the options its table calculates and no
//! mapping of owners (tag `udisks-2.12.1`, its newest on 2027-01-01,
//! commit e6a8f1a91c1: `src/udiskslinuxfilesystem.c:1248` calculates the
//! options, `:1275` hands them to libblockdev's `bd_fs_mount`, and no file
//! of its C sources names `idmap` or `mount_setattr`; `:2507`,
//! `TakeOwnership`, is a recursive `chown` at the administrator's grant),
//! and gvfs asks udisks's `Mount` alone (tag 1.62.0, commit 046d5423ef1,
//! `monitor/udisks2/gvfsudisks2volume.c:1130`, no `idmap` either) -- read
//! from clones of both tags on a build VM (the mediamounts fix report,
//! finding 7). The kernel keeps the other machine's numbers until the
//! coordinator rules otherwise.
//!
//! ```
//! use atomos_media_interface::{FILE_SYSTEMS, Mounted, of};
//!
//! let stick = of("vfat").expect("FAT is the owner's");
//! assert_eq!(stick.kernel, "vfat");
//! assert_eq!(
//!     stick.data(1000, 1000),
//!     "uid=1000,gid=1000,shortname=mixed,utf8=1,showexec,flush"
//! );
//! assert_eq!(of("ext3").map(|found| found.kernel), Some("ext4"));
//! assert!(!of("ntfs").expect("read alone").writable);
//! assert_eq!(of("udf").expect("read alone").mounted, Mounted::ByAct);
//! assert!(of("jfs").is_none() && of("f2fs").is_none());
//! assert_eq!(FILE_SYSTEMS.len(), 8);
//! ```

#![forbid(unsafe_code)]

pub mod protocol;

use atomos_namespace::ReverseDomainName;

/// The media service's name on the system bus, and its interface's.
pub const NAME: ReverseDomainName = atomos_namespace::name!("Media");

/// The media service's one object on the system bus.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("Media");

/// Where the media service's mounter listens: systemd's socket,
/// `atomos-media-mounter.socket`, which only the media service's account
/// may reach, and the one place the service connects to
/// ([`protocol`]).
pub const MOUNTER: &str = "/run/atomos-media-mounter/socket";

/// Where a person's media are mounted: each below `PLACE/<person>/`, where
/// Files' sidebar looks (`atomos_files_model::drives`), as udisks mounts
/// them on a GNOME desktop.
pub const PLACE: &str = "/run/media";

/// The kernel's types of [`FILE_SYSTEMS`], in the table's order: the types
/// the mounter's `AppArmor` profile lets it mount, and no other.
pub const KERNEL_TYPES: [&str; FILE_SYSTEMS.len()] = [
    "vfat", "exfat", "ext4", "btrfs", "xfs", "ntfs3", "udf", "iso9660",
];

/// Whose a mounted file system's files are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Owners {
    /// The file system holds no Unix owners: its files are mounted as the
    /// person's, by the `uid=` and `gid=` options.
    Person,
    /// The file system holds Unix owners, which stay the medium's: the
    /// numbers of the machine that wrote it.
    Medium,
}

/// When a medium is mounted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mounted {
    /// By the service on its own, when it comes while its person is
    /// present -- and by the person's act.
    ByItself,
    /// By the person's act alone, never by the service on its own (UDF:
    /// Q-636, REQ-PERIPHERAL-89).
    ByAct,
}

/// A file system a person's medium is mounted as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSystem {
    /// The types libblkid names it by (udev's `ID_FS_TYPE`), each a member
    /// of [`SIGNATURES`].
    pub signatures: &'static [&'static str],
    /// The kernel's type it is mounted as, handed to `mount(2)`.
    pub kernel: &'static str,
    /// Whether it is mounted to be written; read-only where not.
    pub writable: bool,
    /// When it is mounted.
    pub mounted: Mounted,
    /// Whose its files are.
    pub owners: Owners,
    /// The file system's own options, after `uid=` and `gid=` where its
    /// files are the person's: udisks 2.10's defaults for it
    /// (`data/builtin_mount_options.conf`), never `force`.
    pub options: &'static str,
    /// The option that keeps its journal or log from being replayed,
    /// added wherever it is mounted read-only ([`FileSystem::data`]), so
    /// that a read-only mount writes nothing to the medium (acts-r9):
    /// ext4's `noload` (ext4(5)), XFS's `norecovery` (xfs(5)) and Btrfs's
    /// `rescue=nologreplay` (btrfs-man5(5)); empty for one that has no
    /// journal the kernel replays.
    pub unreplayed: &'static str,
    /// The decision that lets a person's medium be mounted as it.
    pub decision: &'static str,
}

impl FileSystem {
    /// The data `mount(2)` is handed for the person of user `uid` and group
    /// `gid`: their owners first where the files are the person's
    /// ([`Owners::Person`]), then [`FileSystem::options`], and last, where
    /// it is mounted read-only, [`FileSystem::unreplayed`].
    #[must_use]
    pub fn data(&self, uid: u32, gid: u32) -> String {
        let owners = match self.owners {
            Owners::Person => format!("uid={uid},gid={gid}"),
            Owners::Medium => String::new(),
        };
        let unreplayed = if self.writable { "" } else { self.unreplayed };
        [owners.as_str(), self.options, unreplayed]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(",")
    }

    /// The same file system mounted read-only: nothing of the medium
    /// written, its journal not replayed ([`FileSystem::unreplayed`]).
    #[must_use]
    pub const fn read_only(self) -> Self {
        Self {
            writable: false,
            ..self
        }
    }
}

/// The owner's list of the file systems a person's media are mounted as.
const LISTED: &str = "Q-636, amended by D-20261223-0532-2 and D-20261227-1338-2";

/// Every file system a person's stick, card or disc is mounted as, and
/// nothing else: the owner's list (Q-636 as amended by D-20261223-0532-2 and
/// D-20261227-1338-2).
pub const FILE_SYSTEMS: [FileSystem; 8] = [
    FileSystem {
        signatures: &["vfat"],
        kernel: "vfat",
        writable: true,
        mounted: Mounted::ByItself,
        owners: Owners::Person,
        options: "shortname=mixed,utf8=1,showexec,flush",
        unreplayed: "",
        decision: LISTED,
    },
    FileSystem {
        signatures: &["exfat"],
        kernel: "exfat",
        writable: true,
        mounted: Mounted::ByItself,
        owners: Owners::Person,
        options: "iocharset=utf8,errors=remount-ro",
        unreplayed: "",
        decision: LISTED,
    },
    FileSystem {
        signatures: &["ext2", "ext3", "ext4"],
        kernel: "ext4",
        writable: true,
        mounted: Mounted::ByItself,
        owners: Owners::Medium,
        options: "errors=remount-ro",
        unreplayed: "noload",
        decision: LISTED,
    },
    FileSystem {
        signatures: &["btrfs"],
        kernel: "btrfs",
        writable: true,
        mounted: Mounted::ByItself,
        owners: Owners::Medium,
        options: "",
        unreplayed: "rescue=nologreplay",
        decision: "D-20261223-0353, Q-636 as amended by D-20261223-0532-2",
    },
    FileSystem {
        signatures: &["xfs"],
        kernel: "xfs",
        writable: true,
        mounted: Mounted::ByItself,
        owners: Owners::Medium,
        options: "",
        unreplayed: "norecovery",
        decision: "D-20261227-1338-2",
    },
    FileSystem {
        signatures: &["ntfs"],
        kernel: "ntfs3",
        writable: false,
        mounted: Mounted::ByItself,
        owners: Owners::Person,
        options: "windows_names,iocharset=utf8",
        unreplayed: "",
        decision: "D-20261223-0532-2: NTFS read alone, through ntfs3",
    },
    FileSystem {
        signatures: &["udf"],
        kernel: "udf",
        writable: false,
        mounted: Mounted::ByAct,
        owners: Owners::Person,
        options: "iocharset=utf8",
        unreplayed: "",
        decision: "Q-636, decision 0203: UDF read alone, by the person's act (REQ-PERIPHERAL-89)",
    },
    FileSystem {
        signatures: &["iso9660"],
        kernel: "iso9660",
        writable: false,
        mounted: Mounted::ByItself,
        owners: Owners::Person,
        options: "iocharset=utf8,mode=0400,dmode=0500",
        unreplayed: "",
        decision: LISTED,
    },
];

/// The file system a medium libblkid found as `signature` is mounted as,
/// where it is one of [`FILE_SYSTEMS`]; none for any other, which is listed
/// and never mounted.
#[must_use]
pub fn of(signature: &str) -> Option<&'static FileSystem> {
    FILE_SYSTEMS
        .iter()
        .find(|file_system| file_system.signatures.contains(&signature))
}

/// What every mount of a person's medium is, beside read-only where
/// [`FileSystem::writable`] says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Flag {
    /// Set-user-ID and set-group-ID bits and file capabilities not
    /// honoured.
    NoSetIds,
    /// Device files not opened.
    NoDevices,
    /// Nothing executed.
    NoExecution,
    /// No symbolic link followed in a path.
    NoSymbolicLinks,
}

impl Flag {
    /// Its word, as `mount(8)` and the mount table spell it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::NoSetIds => "nosuid",
            Self::NoDevices => "nodev",
            Self::NoExecution => "noexec",
            Self::NoSymbolicLinks => "nosymfollow",
        }
    }
}

/// Every flag every mount of a person's medium carries.
pub const FLAGS: [Flag; 4] = [
    Flag::NoSetIds,
    Flag::NoDevices,
    Flag::NoExecution,
    Flag::NoSymbolicLinks,
];

/// Every signature libblkid (util-linux 2.41.5, Debian 13's) reports with
/// the usage `filesystem`, in the lower case udisks looks it up in -- udisks
/// 2.10.1's `calculate_fs_type` lowers the probed type (`g_ascii_strdown`),
/// so libblkid's `VMFS` and `ReFS` are read as `vmfs` and `refs` -- sorted:
/// what the media service may meet on a medium, and the signatures udisks's
/// options for UDF are laid under where an image has udisks
/// (`atomos_config`'s hardening media).
pub const SIGNATURES: &[&str] = &[
    "apfs",
    "bcachefs",
    "befs",
    "bfs",
    "btrfs",
    "cramfs",
    "drbdproxy_datalog",
    "erofs",
    "exfat",
    "exfs",
    "ext2",
    "ext3",
    "ext4",
    "ext4dev",
    "f2fs",
    "gfs",
    "gfs2",
    "hfs",
    "hfsplus",
    "hpfs",
    "iso9660",
    "jfs",
    "minix",
    "mpool",
    "nilfs2",
    "nss",
    "ntfs",
    "ocfs",
    "ocfs2",
    "oracleasm",
    "refs",
    "reiser4",
    "reiserfs",
    "romfs",
    "squashfs",
    "squashfs3",
    "sysv",
    "ubifs",
    "udf",
    "ufs",
    "vfat",
    "vmfs",
    "vxfs",
    "xenix",
    "xfs",
    "zfs_member",
    "zonefs",
];

#[cfg(test)]
mod tests {
    use super::{
        FILE_SYSTEMS, FLAGS, Flag, KERNEL_TYPES, Mounted, NAME, Owners, PATH, PLACE, SIGNATURES, of,
    };

    /// Verifies: REQ-PERIPHERAL-136, REQ-PERIPHERAL-88. Technique: partition.
    /// Oracle: specification, Q-636 as amended by D-20261223-0532-2 and
    /// D-20261227-1338-2.
    /// Every signature libblkid names, partitioned into the owner's file
    /// systems -- each as its kernel's type -- and every other, which is
    /// mounted as nothing: `f2fs`, `jfs`, `reiserfs`, `ocfs2`, `hfsplus` and
    /// `apfs` among them.
    #[test]
    fn only_the_owner_s_file_systems_are_mounted_each_as_its_kernel_s_type() {
        let owner_s = [
            ("vfat", "vfat"),
            ("exfat", "exfat"),
            ("ext2", "ext4"),
            ("ext3", "ext4"),
            ("ext4", "ext4"),
            ("btrfs", "btrfs"),
            ("xfs", "xfs"),
            ("ntfs", "ntfs3"),
            ("udf", "udf"),
            ("iso9660", "iso9660"),
        ];
        for signature in SIGNATURES {
            let wanted = owner_s
                .iter()
                .find(|(found, _)| found == signature)
                .map(|(_, kernel)| *kernel);
            assert_eq!(
                of(signature).map(|file_system| file_system.kernel),
                wanted,
                "{signature}"
            );
        }
        for refused in [
            "f2fs", "jfs", "reiserfs", "ocfs2", "hfsplus", "apfs", "ext4dev",
        ] {
            assert!(of(refused).is_none(), "{refused}");
        }
        assert!(of("").is_none());
        assert!(
            of("VFAT").is_none(),
            "libblkid's names, as udev writes them"
        );
        // The types the mounter's profile lets it mount are the table's.
        assert!(
            KERNEL_TYPES
                .iter()
                .eq(FILE_SYSTEMS.iter().map(|file_system| &file_system.kernel))
        );
    }

    /// Verifies: REQ-PERIPHERAL-136, REQ-PERIPHERAL-89. Technique: decision-table.
    /// Oracle: specification, D-20261223-0532-2 (NTFS read alone) and Q-636
    /// (UDF read alone, by the person's act).
    /// Each file system's row: written or read alone, mounted by itself or
    /// by the act, whose its files are.
    #[test]
    fn each_file_system_is_written_or_read_alone_by_itself_or_by_the_act_as_decided() {
        let row = |signature: &str| {
            let file_system = of(signature).expect(signature);
            (
                file_system.writable,
                file_system.mounted,
                file_system.owners,
            )
        };
        let person = Owners::Person;
        let medium = Owners::Medium;
        assert_eq!(row("vfat"), (true, Mounted::ByItself, person));
        assert_eq!(row("exfat"), (true, Mounted::ByItself, person));
        assert_eq!(row("ext4"), (true, Mounted::ByItself, medium));
        assert_eq!(row("btrfs"), (true, Mounted::ByItself, medium));
        assert_eq!(row("xfs"), (true, Mounted::ByItself, medium));
        assert_eq!(row("ntfs"), (false, Mounted::ByItself, person));
        assert_eq!(row("udf"), (false, Mounted::ByAct, person));
        assert_eq!(row("iso9660"), (false, Mounted::ByItself, person));
        let by_act: Vec<&str> = FILE_SYSTEMS
            .iter()
            .filter(|file_system| file_system.mounted == Mounted::ByAct)
            .map(|file_system| file_system.kernel)
            .collect();
        assert_eq!(by_act, ["udf"]);
    }

    /// Verifies: REQ-PERIPHERAL-136. Technique: partition. Oracle: specification,
    /// udisks 2.10's defaults; ntfs3's `force` mounts a volume Windows left
    /// dirty or hibernated, which D-20261223-0532-2's reading alone never asks.
    /// Each file system's data for a person: their owners first where its
    /// files are theirs, then its options, and `force` in none.
    #[test]
    fn the_data_names_the_person_where_the_files_are_theirs_and_never_force() {
        let data = |signature: &str| of(signature).expect(signature).data(1001, 1002);
        assert_eq!(
            data("vfat"),
            "uid=1001,gid=1002,shortname=mixed,utf8=1,showexec,flush"
        );
        assert_eq!(
            data("exfat"),
            "uid=1001,gid=1002,iocharset=utf8,errors=remount-ro"
        );
        assert_eq!(
            data("ntfs"),
            "uid=1001,gid=1002,windows_names,iocharset=utf8"
        );
        assert_eq!(data("udf"), "uid=1001,gid=1002,iocharset=utf8");
        assert_eq!(
            data("iso9660"),
            "uid=1001,gid=1002,iocharset=utf8,mode=0400,dmode=0500"
        );
        assert_eq!(data("ext2"), "errors=remount-ro");
        assert_eq!(data("btrfs"), "");
        assert_eq!(data("xfs"), "");
        for file_system in &FILE_SYSTEMS {
            let data = file_system.data(0, 0);
            assert!(
                !data
                    .split(',')
                    .any(|word| word == "force" || word.starts_with("force=")),
                "{}: {data}",
                file_system.kernel
            );
            assert!(!data.starts_with(',') && !data.ends_with(','), "{data}");
            assert_eq!(
                data.contains("uid=0,gid=0"),
                file_system.owners == Owners::Person,
                "{}",
                file_system.kernel
            );
            assert_ne!(file_system.decision, "");
        }
    }

    /// Verifies: REQ-PERIPHERAL-118, REQ-PERIPHERAL-139. Technique: partition.
    /// Oracle: specification -- ext4(5)'s `noload`, xfs(5)'s `norecovery`,
    /// btrfs-man5(5)'s `rescue=nologreplay` (acts-r9: read-only means not
    /// written).
    /// A file system mounted read-only is handed the option that keeps its
    /// journal from being replayed, last; written, never; one with no
    /// journal the kernel replays, nothing more.
    #[test]
    fn a_read_only_mount_replays_no_journal() {
        let read_only = |signature: &str| of(signature).expect(signature).read_only();
        assert_eq!(read_only("ext3").data(1, 1), "errors=remount-ro,noload");
        assert_eq!(read_only("xfs").data(1, 1), "norecovery");
        assert_eq!(read_only("btrfs").data(1, 1), "rescue=nologreplay");
        assert_eq!(
            read_only("vfat").data(1, 1),
            "uid=1,gid=1,shortname=mixed,utf8=1,showexec,flush"
        );
        for file_system in &FILE_SYSTEMS {
            let written = file_system.data(1, 1);
            assert!(
                file_system.unreplayed.is_empty() || !written.contains(file_system.unreplayed),
                "{written}"
            );
            assert!(!file_system.read_only().writable);
            assert_eq!(file_system.read_only().kernel, file_system.kernel);
        }
        // What the table mounts read-only by itself carries it already.
        for file_system in FILE_SYSTEMS
            .iter()
            .filter(|file_system| !file_system.writable)
        {
            assert_eq!(file_system.data(1, 1), file_system.read_only().data(1, 1));
        }
    }

    /// Verifies: REQ-PERIPHERAL-139. Technique: partition. Oracle: specification,
    /// mount(8)'s words.
    /// Every mount's four flags, each its own word.
    #[test]
    fn every_mount_is_nosuid_nodev_noexec_and_nosymfollow() {
        let words: Vec<&str> = FLAGS.iter().map(|flag| flag.word()).collect();
        assert_eq!(words, ["nosuid", "nodev", "noexec", "nosymfollow"]);
        assert_eq!(Flag::NoSymbolicLinks.word(), "nosymfollow");
    }

    /// Verifies: REQ-PERIPHERAL-136. Technique: syntax. Oracle: invariant.
    /// The signatures sorted and once each, every one the table names among
    /// them, and no two rows naming one signature.
    #[test]
    fn every_signature_of_the_table_is_libblkid_s_and_named_by_one_row() {
        assert!(SIGNATURES.windows(2).all(|pair| pair[0] < pair[1]));
        let mut named: Vec<&str> = FILE_SYSTEMS
            .iter()
            .flat_map(|file_system| file_system.signatures.iter().copied())
            .collect();
        assert!(named.iter().all(|signature| SIGNATURES.contains(signature)));
        let count = named.len();
        named.sort_unstable();
        named.dedup();
        assert_eq!(named.len(), count);
    }

    /// Verifies: REQ-PERIPHERAL-139. Technique: syntax. Oracle: specification,
    /// the D-Bus specification's names and paths and decision 0319.
    /// The service's name, object and place, as a client and the build name
    /// them.
    #[test]
    fn the_service_is_named_in_atomos_s_namespace_and_mounts_below_run_media() {
        assert_eq!(NAME, "de.ts13.atomos.Media");
        assert_eq!(PATH, "/de/ts13/atomos/Media");
        assert_eq!(PLACE, "/run/media");
    }
}

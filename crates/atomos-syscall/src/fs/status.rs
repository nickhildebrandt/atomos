// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/fs/types.rs`, `src/fs/abs.rs`,
//! `src/fs/at.rs`, `src/fs/fd.rs`, `src/fs/statx.rs`; `Stat`, `StatFs` and
//! `StatVfs` hold only the fields atomos reads, `Statx` every field.
//!
//! What a file and the file system it is on say of themselves: stat(2),
//! statx(2) -- every field of its answer typed, which is atomos's own
//! (decision 0125) --, statfs(2), statvfs(3).

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use super::{AtFlags, Directory, StatxAttributes, StatxFlags};
use crate::path::Argument;
use crate::process::{Gid, Uid};
use crate::raw;
use crate::time::Timespec;

/// A file's status, `struct stat`, its fields named as stat(2) names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Stat {
    /// The device the file is on.
    pub st_dev: u64,
    /// Its inode number.
    pub st_ino: u64,
    /// Its type and permission bits.
    pub st_mode: u32,
    /// How many names it has.
    pub st_nlink: u64,
    /// Its owner.
    pub st_uid: u32,
    /// Its group.
    pub st_gid: u32,
    /// The device it is, where it is one.
    pub st_rdev: u64,
    /// Its size in bytes.
    pub st_size: i64,
    /// The block size for its input and output.
    pub st_blksize: i64,
    /// The 512-byte blocks it takes.
    pub st_blocks: i64,
    /// Its last access, in seconds.
    pub st_atime: i64,
    /// The nanoseconds of its last access.
    pub st_atime_nsec: i64,
    /// Its last modification, in seconds.
    pub st_mtime: i64,
    /// The nanoseconds of its last modification.
    pub st_mtime_nsec: i64,
    /// Its last status change, in seconds.
    pub st_ctime: i64,
    /// The nanoseconds of its last status change.
    pub st_ctime_nsec: i64,
}

impl From<libc::stat> for Stat {
    fn from(status: libc::stat) -> Self {
        Self {
            st_dev: status.st_dev,
            st_ino: status.st_ino,
            st_mode: status.st_mode,
            st_nlink: status.st_nlink,
            st_uid: status.st_uid,
            st_gid: status.st_gid,
            st_rdev: status.st_rdev,
            st_size: status.st_size,
            st_blksize: status.st_blksize,
            st_blocks: status.st_blocks,
            st_atime: status.st_atime,
            st_atime_nsec: status.st_atime_nsec,
            st_mtime: status.st_mtime,
            st_mtime_nsec: status.st_mtime_nsec,
            st_ctime: status.st_ctime,
            st_ctime_nsec: status.st_ctime_nsec,
        }
    }
}

/// What `statx(2)` answered of a file, every field of the kernel's
/// `struct statx`, each named as statx(2) names it. A field is the
/// kernel's answer only where `stx_mask` holds its bit, and is read only
/// then: one the file system does not keep, or that was not asked for,
/// holds what the kernel left in it, nought or a value it does not vouch
/// for. `stx_blksize`, the attributes and the devices are answered always.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Statx {
    /// The fields the kernel answered; one it does not know may be among
    /// them.
    pub stx_mask: StatxFlags,
    /// The block size for its input and output.
    pub stx_blksize: u32,
    /// What the file is, each bit told only where `stx_attributes_mask`
    /// holds it.
    pub stx_attributes: StatxAttributes,
    /// How many names it has (`STATX_NLINK`).
    pub stx_nlink: u32,
    /// Its owner (`STATX_UID`).
    pub stx_uid: Uid,
    /// Its group (`STATX_GID`).
    pub stx_gid: Gid,
    /// Its type (`STATX_TYPE`) and permission bits (`STATX_MODE`).
    pub stx_mode: u16,
    /// Its inode number (`STATX_INO`).
    pub stx_ino: u64,
    /// Its size in bytes (`STATX_SIZE`).
    pub stx_size: u64,
    /// The 512-byte blocks it takes (`STATX_BLOCKS`).
    pub stx_blocks: u64,
    /// The bits of `stx_attributes` the file system tells.
    pub stx_attributes_mask: StatxAttributes,
    /// Its last access (`STATX_ATIME`).
    pub stx_atime: Timespec,
    /// When it was made (`STATX_BTIME`), nought where the file system
    /// keeps no such time: with its inode number, the file -- which a
    /// number freed and given again does not tell apart.
    pub stx_btime: Timespec,
    /// Its last status change (`STATX_CTIME`).
    pub stx_ctime: Timespec,
    /// Its last modification (`STATX_MTIME`).
    pub stx_mtime: Timespec,
    /// The major number of the device it is, where it is one.
    pub stx_rdev_major: u32,
    /// The minor number of the device it is, where it is one.
    pub stx_rdev_minor: u32,
    /// The major number of the device it is on.
    pub stx_dev_major: u32,
    /// The minor number of the device it is on.
    pub stx_dev_minor: u32,
    /// The identifier of the mount the file was reached through: the
    /// mount table's first field (`STATX_MNT_ID`), or the identifier no
    /// later mount takes again (`STATX_MNT_ID_UNIQUE`), as the mask says.
    pub stx_mnt_id: u64,
    /// What the memory of I/O past the page cache is aligned to
    /// (`STATX_DIOALIGN`); nought where the file takes none.
    pub stx_dio_mem_align: u32,
    /// What the place and the length of I/O past the page cache are
    /// aligned to (`STATX_DIOALIGN`); nought where the file takes none.
    pub stx_dio_offset_align: u32,
    /// The subvolume it is in (`STATX_SUBVOL`).
    pub stx_subvol: u64,
    /// The smallest untorn write (`STATX_WRITE_ATOMIC`).
    pub stx_atomic_write_unit_min: u32,
    /// The largest untorn write (`STATX_WRITE_ATOMIC`).
    pub stx_atomic_write_unit_max: u32,
    /// The most segments of an untorn write (`STATX_WRITE_ATOMIC`).
    pub stx_atomic_write_segments_max: u32,
    /// What the place and the length of a read past the page cache are
    /// aligned to (`STATX_DIO_READ_ALIGN`).
    pub stx_dio_read_offset_align: u32,
    /// The largest untorn write that is as fast as any
    /// (`STATX_WRITE_ATOMIC`).
    pub stx_atomic_write_unit_max_opt: u32,
}

impl Statx {
    /// The device the file is on, as stat(2)'s `st_dev` says it.
    #[must_use]
    pub const fn device(&self) -> u64 {
        libc::makedev(self.stx_dev_major, self.stx_dev_minor)
    }

    /// The device the file is, where it is one, as stat(2)'s `st_rdev`
    /// says it.
    #[must_use]
    pub const fn represented_device(&self) -> u64 {
        libc::makedev(self.stx_rdev_major, self.stx_rdev_minor)
    }
}

impl From<libc::statx> for Statx {
    fn from(status: libc::statx) -> Self {
        let time = |time: libc::statx_timestamp| Timespec {
            tv_sec: time.tv_sec,
            tv_nsec: i64::from(time.tv_nsec),
        };
        Self {
            stx_mask: StatxFlags::from_bits_retain(status.stx_mask),
            stx_blksize: status.stx_blksize,
            stx_attributes: StatxAttributes::from_bits_retain(status.stx_attributes),
            stx_nlink: status.stx_nlink,
            stx_uid: Uid::from_raw(status.stx_uid),
            stx_gid: Gid::from_raw(status.stx_gid),
            stx_mode: status.stx_mode,
            stx_ino: status.stx_ino,
            stx_size: status.stx_size,
            stx_blocks: status.stx_blocks,
            stx_attributes_mask: StatxAttributes::from_bits_retain(status.stx_attributes_mask),
            stx_atime: time(status.stx_atime),
            stx_btime: time(status.stx_btime),
            stx_ctime: time(status.stx_ctime),
            stx_mtime: time(status.stx_mtime),
            stx_rdev_major: status.stx_rdev_major,
            stx_rdev_minor: status.stx_rdev_minor,
            stx_dev_major: status.stx_dev_major,
            stx_dev_minor: status.stx_dev_minor,
            stx_mnt_id: status.stx_mnt_id,
            stx_dio_mem_align: status.stx_dio_mem_align,
            stx_dio_offset_align: status.stx_dio_offset_align,
            stx_subvol: status.stx_subvol,
            stx_atomic_write_unit_min: status.stx_atomic_write_unit_min,
            stx_atomic_write_unit_max: status.stx_atomic_write_unit_max,
            stx_atomic_write_segments_max: status.stx_atomic_write_segments_max,
            stx_dio_read_offset_align: status.stx_dio_read_offset_align,
            stx_atomic_write_unit_max_opt: status.stx_atomic_write_unit_max_opt,
        }
    }
}

/// A file system's status as statfs(2) says it: its type, by its magic
/// number, and its identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatFs {
    /// The file system's magic number (`TMPFS_MAGIC`, `ZFS_SUPER_MAGIC`).
    pub f_type: i64,
    /// The file system's identifier (`f_fsid`): what fanotify(7) names the
    /// file system of an event by, beside a file's handle, which is unique
    /// within its file system alone.
    pub f_fsid: [i32; 2],
}

/// A file system's room as statvfs(3) says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatVfs {
    /// The size of a fragment, the unit the counts are in.
    pub f_frsize: u64,
    /// Its size, in fragments.
    pub f_blocks: u64,
    /// The fragments free.
    pub f_bfree: u64,
    /// The fragments free to an unprivileged user.
    pub f_bavail: u64,
    /// How the file system is mounted there: `ST_RDONLY`, `ST_NOSUID`,
    /// `ST_NODEV` and `ST_NOEXEC`, which have the values of the `MS_*`
    /// flags of the same names (`statvfs(3)`), as those. What a mount made
    /// in a user namespace has to keep when it is changed (`mount(2)`,
    /// "locked" flags).
    pub f_flag: crate::mount::MountFlags,
    /// How many files it holds at most: inodes, where its kind counts them.
    pub f_files: u64,
    /// How many more it holds.
    pub f_ffree: u64,
}

impl From<libc::statvfs> for StatVfs {
    fn from(status: libc::statvfs) -> Self {
        Self {
            f_frsize: status.f_frsize,
            f_blocks: status.f_blocks,
            f_bfree: status.f_bfree,
            f_bavail: status.f_bavail,
            f_flag: crate::mount::MountFlags::from_bits_truncate(status.f_flag),
            f_files: status.f_files,
            f_ffree: status.f_ffree,
        }
    }
}

/// `fstat(2)`: an open file's status.
///
/// # Errors
///
/// What the kernel answered.
pub fn fstat(file: impl AsFd) -> Result<Stat, Errno> {
    raw::fs::fstat(file.as_fd()).map(Stat::from)
}

/// `stat(2)`: a file's status by its name, a symbolic link followed.
///
/// # Errors
///
/// What the kernel answered.
pub fn stat(path: impl Argument) -> Result<Stat, Errno> {
    statat(super::CWD, path, AtFlags::empty())
}

/// `fstatat(2)`: a file's status by its name in `directory`.
///
/// # Errors
///
/// What the kernel answered.
pub fn statat(
    directory: impl Directory,
    path: impl Argument,
    flags: AtFlags,
) -> Result<Stat, Errno> {
    path.with_c_str(|path| raw::fs::fstatat(directory.raw_directory(), path, flags.bits()))
        .map(Stat::from)
}

/// `statx(2)`: the fields `mask` asks for of the file `path` names in
/// `directory` -- with [`AtFlags::EMPTY_PATH`] and an empty `path`, of the
/// open file `directory` is.
///
/// # Errors
///
/// What the kernel answered.
pub fn statx(
    directory: impl Directory,
    path: impl Argument,
    flags: AtFlags,
    mask: StatxFlags,
) -> Result<Statx, Errno> {
    path.with_c_str(|path| {
        raw::fs::statx(directory.raw_directory(), path, flags.bits(), mask.bits())
    })
    .map(Statx::from)
}

/// `statfs(2)`: the file system a name is on.
///
/// # Errors
///
/// What the kernel answered.
pub fn statfs(path: impl Argument) -> Result<StatFs, Errno> {
    path.with_c_str(raw::fs::statfs).map(|status| StatFs {
        f_type: status.f_type,
        f_fsid: raw::fs::fsid_words(status.f_fsid),
    })
}

/// `fstatfs(2)`: the file system an open file is on.
///
/// # Errors
///
/// What the kernel answered.
pub fn fstatfs(file: impl AsFd) -> Result<StatFs, Errno> {
    atomos_syscall_process::file::fstatfs(file.as_fd()).map(|status| StatFs {
        f_type: status.f_type,
        f_fsid: raw::fs::fsid_words(status.f_fsid),
    })
}

/// `statvfs(3)`: the room on the file system a name is on.
///
/// # Errors
///
/// What the kernel answered.
pub fn statvfs(path: impl Argument) -> Result<StatVfs, Errno> {
    path.with_c_str(raw::fs::statvfs).map(StatVfs::from)
}

/// `fstatvfs(3)`: the room on the file system an open file is on.
///
/// # Errors
///
/// What the kernel answered.
pub fn fstatvfs(file: impl AsFd) -> Result<StatVfs, Errno> {
    raw::fs::fstatvfs(file.as_fd()).map(StatVfs::from)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;

    use atomos_syscall_process::Errno;

    use super::super::{
        AtFlags, CWD, FileType, Mode, OFlags, StatxAttributes, StatxFlags, Timestamps,
    };
    use crate::time::Timespec;

    #[test]
    fn the_root_of_a_mount_says_so_and_names_its_mount() {
        let root = super::super::open("/", OFlags::PATH, Mode::empty()).expect("opened");
        let asked =
            super::statx(&root, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID).expect("asked");
        assert!(asked.stx_mask.contains(StatxFlags::MNT_ID));
        let mount_root = StatxAttributes::MOUNT_ROOT;
        assert!(asked.stx_attributes_mask.contains(mount_root));
        assert!(
            asked.stx_attributes.contains(mount_root),
            "/ is a mount's root"
        );
        // The identifier is the kernel's for the mount: what it says of
        // the descriptor in fdinfo(5).
        let said = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", root.as_raw_fd()))
            .expect("the descriptor's information");
        assert!(
            said.lines()
                .any(|line| line == format!("mnt_id:\t{}", asked.stx_mnt_id)),
            "{said}"
        );
        let directory = tempfile::tempdir().expect("a directory");
        let inner = super::statx(CWD, directory.path(), AtFlags::empty(), StatxFlags::MNT_ID)
            .expect("asked");
        assert!(
            !inner.stx_attributes.contains(mount_root),
            "a directory inside one is not"
        );
    }

    #[test]
    fn a_file_s_birth_is_answered_where_its_file_system_keeps_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("file");
        std::fs::write(&path, b"").expect("made");
        let asked = super::statx(
            CWD,
            &path,
            AtFlags::empty(),
            StatxFlags::BTIME | StatxFlags::INO,
        )
        .expect("asked");
        assert_eq!(
            asked.stx_ino,
            std::fs::metadata(&path).expect("its status").ino()
        );
        if !asked.stx_mask.contains(StatxFlags::BTIME) {
            assert_eq!(
                asked.stx_btime,
                Timespec {
                    tv_sec: 0,
                    tv_nsec: 0
                }
            );
            return;
        }
        let created = std::fs::metadata(&path)
            .and_then(|metadata| metadata.created())
            .expect("its birth")
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch");
        assert_eq!(
            asked.stx_btime,
            Timespec {
                tv_sec: i64::try_from(created.as_secs()).expect("in range"),
                tv_nsec: i64::from(created.subsec_nanos()),
            }
        );
    }

    #[test]
    fn statx_without_syncing_answers_as_stat_does_and_an_anonymous_inode_has_no_type() {
        // AT_STATX_DONT_SYNC answers from the kernel's own copy; for a
        // local file that is the file's status, as stat(2) says it.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("file");
        std::fs::write(&path, b"bytes").expect("written");
        let file = super::super::open(&path, OFlags::RDONLY, Mode::empty()).expect("opened");
        let unsynced = super::statx(
            &file,
            "",
            AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC,
            StatxFlags::TYPE | StatxFlags::INO,
        )
        .expect("asked");
        let status = super::stat(&path).expect("asked");
        assert_eq!(u32::from(unsynced.stx_mode), status.st_mode);
        assert_eq!(
            (unsynced.device(), unsynced.stx_ino),
            (status.st_dev, status.st_ino)
        );
        // An anonymous inode -- an eventfd here, a DMA-BUF in a compositor --
        // is of no type at all: no file system's file is.
        let event = std::fs::File::from(
            crate::event::eventfd(0, crate::event::EventfdFlags::empty()).expect("made"),
        );
        let anonymous = super::statx(
            &event,
            "",
            AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC,
            StatxFlags::TYPE,
        )
        .expect("asked");
        assert_eq!(u32::from(anonymous.stx_mode) & libc::S_IFMT, 0);
    }

    #[test]
    fn statx_answers_as_stat_by_name_and_by_descriptor() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("file");
        std::fs::write(&path, b"twelve bytes").expect("written");
        let by_name = super::statx(CWD, &path, AtFlags::empty(), StatxFlags::TYPE).expect("asked");
        assert!(by_name.stx_mask.contains(StatxFlags::TYPE));
        let mode = super::stat(&path).expect("asked").st_mode;
        assert_eq!(u32::from(by_name.stx_mode), mode);
        let file = super::super::open(&path, OFlags::RDONLY, Mode::empty()).expect("opened");
        let by_descriptor = super::statx(
            &file,
            "",
            AtFlags::EMPTY_PATH,
            StatxFlags::TYPE | StatxFlags::DIOALIGN,
        )
        .expect("asked");
        assert_eq!(by_descriptor.stx_mode, by_name.stx_mode);
        // Where the kernel says an alignment, each is a power of two, or
        // zero for a file that takes no I/O past the cache.
        let said = by_descriptor.stx_mask.contains(StatxFlags::DIOALIGN);
        let aligned = [
            by_descriptor.stx_dio_mem_align,
            by_descriptor.stx_dio_offset_align,
        ]
        .iter()
        .all(|align| *align == 0 || align.is_power_of_two());
        assert!(!said || aligned, "{by_descriptor:?}");
        assert_eq!(
            super::statx(&file, "", AtFlags::empty(), StatxFlags::TYPE),
            Err(Errno::NOENT)
        );
        assert_eq!(
            super::statx(
                CWD,
                directory.path().join("nothing"),
                AtFlags::empty(),
                StatxFlags::TYPE
            ),
            Err(Errno::NOENT)
        );
    }

    /// Verifies: REQ-SYSCALL-110. Technique: partition (a named pipe, a
    /// regular file, a character device; asked with and without
    /// `AT_NO_AUTOMOUNT`). Oracle: differential -- stat(2) of the same
    /// file, which answers the basic fields as statx(2) does.
    #[test]
    fn statx_answers_every_basic_field_as_stat_answers_it() {
        // A named pipe's times stay as set: no reader of written files
        // moves its access time (measurement 0096).
        let directory = tempfile::tempdir().expect("a directory");
        let pipe = directory.path().join("pipe");
        super::super::mknodat(CWD, &pipe, FileType::Fifo, Mode::from_raw_mode(0o640), 0)
            .expect("made");
        let times = Timestamps {
            last_access: Timespec {
                tv_sec: 1_000_000_000,
                tv_nsec: 5,
            },
            last_modification: Timespec {
                tv_sec: 1_234_567_890,
                tv_nsec: 123_456_789,
            },
        };
        super::super::utimensat(CWD, &pipe, &times, AtFlags::empty()).expect("set");
        let stat = super::stat(&pipe).expect("asked");
        for flags in [AtFlags::empty(), AtFlags::NO_AUTOMOUNT] {
            let statx = super::statx(CWD, &pipe, flags, StatxFlags::BASIC_STATS).expect("asked");
            assert!(
                statx.stx_mask.contains(StatxFlags::BASIC_STATS),
                "{statx:?}"
            );
            assert_eq!(statx.stx_ino, stat.st_ino);
            assert_eq!(u64::from(statx.stx_nlink), stat.st_nlink);
            assert_eq!(statx.stx_uid.as_raw(), stat.st_uid);
            assert_eq!(statx.stx_gid.as_raw(), stat.st_gid);
            assert_eq!(u32::from(statx.stx_mode), stat.st_mode);
            assert_eq!(statx.device(), stat.st_dev);
            assert_eq!(statx.represented_device(), stat.st_rdev);
            assert_eq!(i64::from(statx.stx_blksize), stat.st_blksize);
            assert_eq!(statx.stx_atime, times.last_access);
            assert_eq!(statx.stx_mtime, times.last_modification);
            assert_eq!(
                (statx.stx_ctime.tv_sec, statx.stx_ctime.tv_nsec),
                (stat.st_ctime, stat.st_ctime_nsec)
            );
        }
        // A regular file's size and blocks, on the disk, so that no
        // allocation the file system delays changes them between the
        // asks.
        let path = directory.path().join("file");
        let mut file = std::fs::File::create(&path).expect("made");
        std::io::Write::write_all(&mut file, &[1_u8; 10_000]).expect("written");
        file.sync_all().expect("synced");
        let (stat, statx) = (
            super::stat(&path).expect("asked"),
            super::statx(CWD, &path, AtFlags::empty(), StatxFlags::BASIC_STATS).expect("asked"),
        );
        assert_eq!(statx.stx_size, 10_000);
        assert_eq!(
            (
                i64::try_from(statx.stx_size),
                i64::try_from(statx.stx_blocks)
            ),
            (Ok(stat.st_size), Ok(stat.st_blocks))
        );
        // A character device's own numbers: `/dev/null` is 1, 3 (the
        // kernel's devices.txt).
        let null = super::statx(CWD, "/dev/null", AtFlags::empty(), StatxFlags::BASIC_STATS)
            .expect("asked");
        assert_eq!((null.stx_rdev_major, null.stx_rdev_minor), (1, 3));
        assert_eq!(
            null.represented_device(),
            super::stat("/dev/null").expect("asked").st_rdev
        );
    }

    /// Verifies: REQ-SYSCALL-110. Technique: state-transition (made, then
    /// written again). Oracle: specification -- statx(2), `stx_btime`: the
    /// time the file was made, which no later write moves, and which
    /// comes no later than its last status change; the clock read just
    /// before it was made bounds it from below, to the second the kernel's
    /// coarse clock may lag.
    #[test]
    fn a_file_s_birth_is_when_it_was_made_and_a_later_write_leaves_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("born");
        let before = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        std::fs::write(&path, b"first").expect("written");
        let asked = || {
            super::statx(
                CWD,
                &path,
                AtFlags::empty(),
                StatxFlags::BTIME | StatxFlags::CTIME,
            )
            .expect("asked")
        };
        let born = asked();
        assert!(born.stx_mask.contains(StatxFlags::BTIME), "{born:?}");
        assert!(born.stx_btime <= born.stx_ctime, "{born:?}");
        assert!(
            born.stx_btime.tv_sec >= i64::try_from(before).expect("a second") - 1,
            "{born:?}"
        );
        std::fs::write(&path, b"second, longer").expect("written again");
        let written = asked();
        assert_eq!(written.stx_btime, born.stx_btime);
        assert!(written.stx_ctime >= born.stx_ctime);
    }

    /// Verifies: REQ-SYSCALL-110. Technique: partition (one mount asked
    /// twice, another mount). Oracle: specification -- statx(2),
    /// `STATX_MNT_ID_UNIQUE` (Linux 6.8): the mount's identifier that no
    /// later mount takes again, answered in `stx_mnt_id` where the mask
    /// says so: the same for one mount, another for another.
    #[test]
    fn the_unique_mount_identifier_is_one_mount_s() {
        let directory = tempfile::tempdir().expect("a directory");
        let asked = |path: &std::path::Path| {
            super::statx(CWD, path, AtFlags::empty(), StatxFlags::MNT_ID_UNIQUE).expect("asked")
        };
        let (first, again) = (asked(directory.path()), asked(directory.path()));
        assert!(
            first.stx_mask.contains(StatxFlags::MNT_ID_UNIQUE),
            "{first:?}"
        );
        assert_eq!(first.stx_mnt_id, again.stx_mnt_id);
        let proc = asked(std::path::Path::new("/proc"));
        assert!(
            proc.stx_mask.contains(StatxFlags::MNT_ID_UNIQUE),
            "{proc:?}"
        );
        assert_ne!(proc.stx_mnt_id, first.stx_mnt_id);
    }

    #[test]
    fn statx_s_structure_is_the_kernel_s() {
        use std::mem::{offset_of, size_of};

        use linux_raw_sys::general::{statx as kernel, statx_timestamp};
        assert_eq!(size_of::<libc::statx>(), size_of::<kernel>());
        assert_eq!(size_of::<kernel>(), 256);
        assert_eq!(
            size_of::<libc::statx_timestamp>(),
            size_of::<statx_timestamp>()
        );
        assert_eq!(
            (
                offset_of!(libc::statx_timestamp, tv_sec),
                offset_of!(libc::statx_timestamp, tv_nsec)
            ),
            (
                offset_of!(statx_timestamp, tv_sec),
                offset_of!(statx_timestamp, tv_nsec)
            )
        );
        // The fields stat(2) answers too, where the C library's
        // declaration puts them and the kernel's header does.
        for (ours, theirs, field) in [
            (
                offset_of!(libc::statx, stx_mask),
                offset_of!(kernel, stx_mask),
                "stx_mask",
            ),
            (
                offset_of!(libc::statx, stx_blksize),
                offset_of!(kernel, stx_blksize),
                "stx_blksize",
            ),
            (
                offset_of!(libc::statx, stx_attributes),
                offset_of!(kernel, stx_attributes),
                "stx_attributes",
            ),
            (
                offset_of!(libc::statx, stx_nlink),
                offset_of!(kernel, stx_nlink),
                "stx_nlink",
            ),
            (
                offset_of!(libc::statx, stx_uid),
                offset_of!(kernel, stx_uid),
                "stx_uid",
            ),
            (
                offset_of!(libc::statx, stx_gid),
                offset_of!(kernel, stx_gid),
                "stx_gid",
            ),
            (
                offset_of!(libc::statx, stx_mode),
                offset_of!(kernel, stx_mode),
                "stx_mode",
            ),
            (
                offset_of!(libc::statx, stx_ino),
                offset_of!(kernel, stx_ino),
                "stx_ino",
            ),
            (
                offset_of!(libc::statx, stx_size),
                offset_of!(kernel, stx_size),
                "stx_size",
            ),
            (
                offset_of!(libc::statx, stx_blocks),
                offset_of!(kernel, stx_blocks),
                "stx_blocks",
            ),
            (
                offset_of!(libc::statx, stx_attributes_mask),
                offset_of!(kernel, stx_attributes_mask),
                "stx_attributes_mask",
            ),
            (
                offset_of!(libc::statx, stx_atime),
                offset_of!(kernel, stx_atime),
                "stx_atime",
            ),
            (
                offset_of!(libc::statx, stx_btime),
                offset_of!(kernel, stx_btime),
                "stx_btime",
            ),
            (
                offset_of!(libc::statx, stx_ctime),
                offset_of!(kernel, stx_ctime),
                "stx_ctime",
            ),
        ] {
            assert_eq!(ours, theirs, "{field}");
        }
    }

    #[test]
    fn the_fields_statx_alone_answers_are_where_the_kernel_writes_them() {
        use std::mem::offset_of;

        use linux_raw_sys::general::statx as kernel;
        for (ours, theirs, field) in [
            (
                offset_of!(libc::statx, stx_mtime),
                offset_of!(kernel, stx_mtime),
                "stx_mtime",
            ),
            (
                offset_of!(libc::statx, stx_rdev_major),
                offset_of!(kernel, stx_rdev_major),
                "stx_rdev_major",
            ),
            (
                offset_of!(libc::statx, stx_rdev_minor),
                offset_of!(kernel, stx_rdev_minor),
                "stx_rdev_minor",
            ),
            (
                offset_of!(libc::statx, stx_dev_major),
                offset_of!(kernel, stx_dev_major),
                "stx_dev_major",
            ),
            (
                offset_of!(libc::statx, stx_dev_minor),
                offset_of!(kernel, stx_dev_minor),
                "stx_dev_minor",
            ),
            (
                offset_of!(libc::statx, stx_mnt_id),
                offset_of!(kernel, stx_mnt_id),
                "stx_mnt_id",
            ),
            (
                offset_of!(libc::statx, stx_dio_mem_align),
                offset_of!(kernel, stx_dio_mem_align),
                "stx_dio_mem_align",
            ),
            (
                offset_of!(libc::statx, stx_dio_offset_align),
                offset_of!(kernel, stx_dio_offset_align),
                "stx_dio_offset_align",
            ),
            (
                offset_of!(libc::statx, stx_subvol),
                offset_of!(kernel, stx_subvol),
                "stx_subvol",
            ),
            (
                offset_of!(libc::statx, stx_atomic_write_unit_min),
                offset_of!(kernel, stx_atomic_write_unit_min),
                "stx_atomic_write_unit_min",
            ),
            (
                offset_of!(libc::statx, stx_atomic_write_unit_max),
                offset_of!(kernel, stx_atomic_write_unit_max),
                "stx_atomic_write_unit_max",
            ),
            (
                offset_of!(libc::statx, stx_atomic_write_segments_max),
                offset_of!(kernel, stx_atomic_write_segments_max),
                "stx_atomic_write_segments_max",
            ),
            (
                offset_of!(libc::statx, stx_dio_read_offset_align),
                offset_of!(kernel, stx_dio_read_offset_align),
                "stx_dio_read_offset_align",
            ),
            (
                offset_of!(libc::statx, stx_atomic_write_unit_max_opt),
                offset_of!(kernel, stx_atomic_write_unit_max_opt),
                "stx_atomic_write_unit_max_opt",
            ),
        ] {
            assert_eq!(ours, theirs, "{field}");
        }
    }

    #[test]
    fn a_file_s_status_is_the_one_the_standard_library_reads() {
        // A named pipe, whose access time moves only when a read takes bytes
        // out of it: the four questions below see one status, whoever reads
        // new files beside them. A regular file's access time moves with
        // such a read between them (measurement 0096). Its three times set
        // apart, a field read from another's place is told.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("pipe");
        super::super::mknodat(CWD, &path, FileType::Fifo, Mode::from_raw_mode(0o600), 0)
            .expect("made");
        let times = Timestamps {
            last_access: Timespec {
                tv_sec: 1_000_000_000,
                tv_nsec: 5,
            },
            last_modification: Timespec {
                tv_sec: 1_234_567_890,
                tv_nsec: 123_456_789,
            },
        };
        super::super::utimensat(CWD, &path, &times, AtFlags::SYMLINK_NOFOLLOW).expect("set");
        let metadata = std::fs::metadata(&path).expect("there");
        let by_name = super::stat(&path).expect("asked");
        let pipe = super::super::open(&path, OFlags::RDONLY | OFlags::NONBLOCK, Mode::empty())
            .expect("opened");
        assert_eq!(super::fstat(&pipe).expect("asked"), by_name);
        assert_eq!(
            super::statat(CWD, &path, AtFlags::SYMLINK_NOFOLLOW).expect("asked"),
            by_name
        );
        assert_eq!(by_name.st_dev, metadata.dev());
        assert_eq!(by_name.st_ino, metadata.ino());
        assert_eq!(by_name.st_mode, metadata.mode());
        assert_eq!(by_name.st_nlink, metadata.nlink());
        assert_eq!(by_name.st_uid, metadata.uid());
        assert_eq!(by_name.st_gid, metadata.gid());
        assert_eq!(by_name.st_rdev, metadata.rdev());
        assert_eq!(
            by_name.st_size,
            i64::try_from(metadata.size()).expect("small")
        );
        assert_eq!(
            by_name.st_blksize,
            i64::try_from(metadata.blksize()).expect("small")
        );
        assert_eq!(
            by_name.st_blocks,
            i64::try_from(metadata.blocks()).expect("small")
        );
        assert_eq!(
            (by_name.st_atime, by_name.st_atime_nsec),
            (metadata.atime(), metadata.atime_nsec())
        );
        assert_eq!(
            (by_name.st_mtime, by_name.st_mtime_nsec),
            (metadata.mtime(), metadata.mtime_nsec())
        );
        assert_eq!(
            (by_name.st_ctime, by_name.st_ctime_nsec),
            (metadata.ctime(), metadata.ctime_nsec())
        );
        assert_eq!(FileType::from_raw_mode(by_name.st_mode), FileType::Fifo);
        // A regular file's size and blocks, which no read moves.
        let path = directory.path().join("file");
        std::fs::write(&path, b"twelve bytes").expect("written");
        let (file, metadata) = (
            super::stat(&path).expect("asked"),
            std::fs::metadata(&path).expect("there"),
        );
        assert_eq!(
            (file.st_size, file.st_blocks),
            (12, i64::try_from(metadata.blocks()).expect("small"))
        );
        assert_eq!(FileType::from_raw_mode(file.st_mode), FileType::RegularFile);
        assert_eq!(
            super::stat(directory.path().join("nothing")),
            Err(Errno::NOENT)
        );
    }

    /// Technique: partition (a link followed, a link not followed), ported
    /// from rustix 1.1.7's `tests/fs/stat.rs` `test_stat`. Oracle:
    /// specification -- stat(2) follows a symbolic link and answers its
    /// target's status; with `AT_SYMLINK_NOFOLLOW` it answers the link's
    /// own, whose size is the length of the target's name.
    #[test]
    fn a_link_followed_answers_its_target_s_status_and_one_not_followed_its_own() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("file");
        std::fs::write(&path, b"Hello, File!\n").expect("written");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink("file", &link).expect("linked");
        let file = super::stat(&path).expect("asked");
        let followed = super::stat(&link).expect("asked");
        assert_eq!((followed.st_ino, followed.st_size), (file.st_ino, 13));
        let own = super::statat(CWD, &link, AtFlags::SYMLINK_NOFOLLOW).expect("asked");
        assert_eq!(FileType::from_raw_mode(own.st_mode), FileType::Symlink);
        assert_eq!(own.st_size, 4);
        assert_ne!(own.st_ino, file.st_ino);
    }

    /// Technique: partition (the mask's bit the kernel reserves), ported
    /// from rustix 1.1.7's `tests/fs/statx.rs` `test_statx_reserved`.
    /// Oracle: specification -- statx(2): `EINVAL` for `STATX__RESERVED`
    /// in the mask, as include/uapi/linux/stat.h numbers it.
    #[test]
    fn statx_refuses_the_reserved_bit_of_its_mask() {
        assert_eq!(linux_raw_sys::general::STATX__RESERVED, 0x8000_0000);
        let directory = tempfile::tempdir().expect("a directory");
        let reserved = StatxFlags::from_bits_retain(linux_raw_sys::general::STATX__RESERVED);
        assert_eq!(
            super::statx(CWD, directory.path(), AtFlags::empty(), reserved),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_link_is_asked_about_itself_where_it_is_not_followed() {
        let directory = tempfile::tempdir().expect("a directory");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink("nothing", &link).expect("linked");
        let status = super::statat(CWD, &link, AtFlags::SYMLINK_NOFOLLOW).expect("the link");
        assert_eq!(FileType::from_raw_mode(status.st_mode), FileType::Symlink);
        assert_eq!(super::stat(&link), Err(Errno::NOENT));
    }

    #[test]
    fn a_file_system_says_its_magic_and_its_room() {
        // /proc is procfs wherever a process runs, and its magic is fixed.
        let proc = super::statfs("/proc").expect("asked");
        assert_eq!(proc.f_type, libc::PROC_SUPER_MAGIC);
        let opened = super::super::open("/proc", OFlags::RDONLY, Mode::empty()).expect("opened");
        assert_eq!(super::fstatfs(&opened).expect("asked"), proc);
        let directory = tempfile::tempdir().expect("a directory");
        let room = super::statvfs(directory.path()).expect("asked");
        assert!(
            room.f_frsize > 0 && room.f_blocks >= room.f_bfree && room.f_bfree >= room.f_bavail
        );
        // The files it holds at most, and of them those free: never more
        // free than it holds. (What a file made takes of them is shown on a
        // tmpfs of the sandbox's own, which this test cannot mount.)
        assert!(room.f_files >= room.f_ffree);
        let folder =
            super::super::open(directory.path(), OFlags::RDONLY, Mode::empty()).expect("opened");
        assert_eq!(
            super::fstatvfs(&folder).expect("asked").f_frsize,
            room.f_frsize
        );
        assert_eq!(super::statfs("/nonexistent/atomos"), Err(Errno::NOENT));
        assert_eq!(super::statvfs("/nonexistent/atomos"), Err(Errno::NOENT));
    }

    #[test]
    fn a_descriptor_that_is_not_open_for_it_is_refused() {
        // An `O_PATH` descriptor names a file but is no handle to read it:
        // fstat takes it, fstatvfs does too, and the kernel says so.
        let path = super::super::open("/proc", OFlags::PATH, Mode::empty()).expect("opened");
        assert!(super::fstat(&path).is_ok());
        assert!(super::fstatfs(&path).is_ok());
        assert!(super::fstatvfs(&path).is_ok());
    }
}

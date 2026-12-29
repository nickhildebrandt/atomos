// SPDX-License-Identifier: Apache-2.0

//! Follows `rustix`: `src/backend/libc/fs/types.rs`, `src/fs/abs.rs`,
//! `src/fs/at.rs`, `src/fs/fd.rs`, `src/fs/statx.rs`; each structure holds only
//! the fields atomos reads.
//!
//! What a file and the file system it is on say of themselves: stat(2),
//! statfs(2), statvfs(3).

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use super::{AtFlags, Directory, StatxFlags};
use crate::path::Argument;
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

/// What `statx(2)` answered of a file, its fields named as statx(2) names
/// them; a field is the kernel's answer only where `stx_mask` says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Statx {
    /// The fields the kernel answered, `STATX_*` bits; one it does not
    /// know may be among them.
    pub stx_mask: u32,
    /// Its type and permission bits (`STATX_TYPE`, `STATX_MODE`).
    pub stx_mode: u16,
    /// What the memory of I/O past the page cache is aligned to
    /// (`STATX_DIOALIGN`); zero where the file takes none.
    pub stx_dio_mem_align: u32,
    /// What the place and the length of I/O past the page cache are
    /// aligned to (`STATX_DIOALIGN`); zero where the file takes none.
    pub stx_dio_offset_align: u32,
    /// What the file is, `STATX_ATTR_*` bits, each told only where
    /// `stx_attributes_mask` holds it.
    pub stx_attributes: u64,
    /// The `STATX_ATTR_*` bits the file system tells.
    pub stx_attributes_mask: u64,
    /// The identifier of the mount the file was reached through
    /// (`STATX_MNT_ID`).
    pub stx_mnt_id: u64,
    /// The device of the file system that holds it, as `st_dev` says it:
    /// `stx_dev_major` and `stx_dev_minor` made one, answered always.
    pub stx_dev: u64,
    /// Its inode number in that file system (`STATX_INO`).
    pub stx_ino: u64,
    /// When it was made (`STATX_BTIME`), zero where the file system keeps
    /// no such time: with its inode number, the file -- which a number
    /// freed and given again does not tell apart.
    pub stx_btime: Timespec,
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
    .map(|status| Statx {
        stx_mask: status.stx_mask,
        stx_mode: status.stx_mode,
        stx_dio_mem_align: status.stx_dio_mem_align,
        stx_dio_offset_align: status.stx_dio_offset_align,
        stx_attributes: status.stx_attributes,
        stx_attributes_mask: status.stx_attributes_mask,
        stx_mnt_id: status.stx_mnt_id,
        stx_dev: libc::makedev(status.stx_dev_major, status.stx_dev_minor),
        stx_ino: status.stx_ino,
        stx_btime: Timespec {
            tv_sec: status.stx_btime.tv_sec,
            tv_nsec: i64::from(status.stx_btime.tv_nsec),
        },
    })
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
        assert_ne!(asked.stx_mask & StatxFlags::MNT_ID.bits(), 0);
        let mount_root = StatxAttributes::MOUNT_ROOT.bits();
        assert_ne!(asked.stx_attributes_mask & mount_root, 0);
        assert_ne!(asked.stx_attributes & mount_root, 0, "/ is a mount's root");
        // The identifier is the kernel's for the mount: what it says of
        // the descriptor in fdinfo(5).
        let said = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", root.as_raw_fd()))
            .expect("the descriptor's information");
        assert!(
            said.lines()
                .any(|line| line == format!("mnt_id:\t{}", asked.stx_mnt_id)),
            "{said}"
        );
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let inner = super::statx(CWD, directory.path(), AtFlags::empty(), StatxFlags::MNT_ID)
            .expect("asked");
        assert_eq!(
            inner.stx_attributes & mount_root,
            0,
            "a directory inside one is not"
        );
    }

    #[test]
    fn a_file_s_birth_is_answered_where_its_file_system_keeps_it() {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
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
        if asked.stx_mask & StatxFlags::BTIME.bits() == 0 {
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
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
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
            (unsynced.stx_dev, unsynced.stx_ino),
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
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let path = directory.path().join("file");
        std::fs::write(&path, b"twelve bytes").expect("written");
        let by_name = super::statx(CWD, &path, AtFlags::empty(), StatxFlags::TYPE).expect("asked");
        assert_ne!(by_name.stx_mask & StatxFlags::TYPE.bits(), 0);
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
        if by_descriptor.stx_mask & StatxFlags::DIOALIGN.bits() != 0 {
            for align in [
                by_descriptor.stx_dio_mem_align,
                by_descriptor.stx_dio_offset_align,
            ] {
                assert!(align == 0 || align.is_power_of_two(), "{by_descriptor:?}");
            }
        }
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

    #[test]
    fn statx_s_structure_is_the_kernel_s() {
        use std::mem::{offset_of, size_of};

        use linux_raw_sys::general::statx as kernel;
        assert_eq!(size_of::<libc::statx>(), size_of::<kernel>());
        assert_eq!(size_of::<kernel>(), 256);
        for (ours, theirs) in [
            (
                offset_of!(libc::statx, stx_mask),
                offset_of!(kernel, stx_mask),
            ),
            (
                offset_of!(libc::statx, stx_mode),
                offset_of!(kernel, stx_mode),
            ),
            (
                offset_of!(libc::statx, stx_dio_mem_align),
                offset_of!(kernel, stx_dio_mem_align),
            ),
            (
                offset_of!(libc::statx, stx_dio_offset_align),
                offset_of!(kernel, stx_dio_offset_align),
            ),
        ] {
            assert_eq!(ours, theirs);
        }
    }

    #[test]
    fn a_file_s_status_is_the_one_the_standard_library_reads() {
        // A named pipe, whose access time moves only when a read takes bytes
        // out of it: the four questions below see one status, whoever reads
        // new files beside them. A regular file's access time moves with
        // such a read between them (measurement 0096). Its three times set
        // apart, a field read from another's place is told.
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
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
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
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
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let reserved = StatxFlags::from_bits_retain(linux_raw_sys::general::STATX__RESERVED);
        assert_eq!(
            super::statx(CWD, directory.path(), AtFlags::empty(), reserved),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_link_is_asked_about_itself_where_it_is_not_followed() {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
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
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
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

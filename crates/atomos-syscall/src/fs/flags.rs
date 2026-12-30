// SPDX-License-Identifier: Apache-2.0

//! Follows `rustix`: `src/backend/libc/fs/types.rs`, `src/fs/constants.rs`,
//! `src/fs/seek_from.rs`, `src/fs/statx.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! The flag sets and kinds the file calls take, each a typed value of the
//! C library's constants.

use bitflags::bitflags;

bitflags! {
    /// `O_*`: how [`open`](super::open) opens a file, and the status
    /// flags of an open one ([`fcntl_getfl`](super::fcntl_getfl)).
    ///
    /// A set the kernel hands back keeps every bit it set, a name here or
    /// not (`O_LARGEFILE`, for one).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct OFlags: u32 {
        /// `O_RDONLY`: for reading. It is no bit: a set without
        /// [`OFlags::WRONLY`] or [`OFlags::RDWR`] opens for reading.
        const RDONLY = libc::O_RDONLY as u32;
        /// `O_WRONLY`: for writing.
        const WRONLY = libc::O_WRONLY as u32;
        /// `O_RDWR`: for reading and writing.
        const RDWR = libc::O_RDWR as u32;
        /// `O_CREAT`: made if it is not there.
        const CREATE = libc::O_CREAT as u32;
        /// `O_EXCL`: with [`OFlags::CREATE`], made or refused; on a block
        /// device, opened only if nobody has it mounted or open so.
        const EXCL = libc::O_EXCL as u32;
        /// `O_NOCTTY`: a terminal opened is not made the controlling one.
        const NOCTTY = libc::O_NOCTTY as u32;
        /// `O_TRUNC`: cut to nothing.
        const TRUNC = libc::O_TRUNC as u32;
        /// `O_NONBLOCK`: no call on it waits.
        const NONBLOCK = libc::O_NONBLOCK as u32;
        /// `O_DIRECT`: past the page cache.
        const DIRECT = libc::O_DIRECT as u32;
        /// `O_DIRECTORY`: a directory, or refused.
        const DIRECTORY = libc::O_DIRECTORY as u32;
        /// `O_NOFOLLOW`: a symbolic link as the last name is refused.
        const NOFOLLOW = libc::O_NOFOLLOW as u32;
        /// `O_PATH`: a place in the tree, opened for nothing but naming it.
        const PATH = libc::O_PATH as u32;
        /// `O_TMPFILE`: an unnamed file in the directory named.
        const TMPFILE = libc::O_TMPFILE as u32;

        // A set the kernel hands back keeps the bits it set.
        const _ = !0;
    }
}

bitflags! {
    /// `S_I*`: a file's permission bits.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Mode: u32 {
        /// `S_IRUSR`: the owner may read.
        const RUSR = libc::S_IRUSR;
        /// `S_IWUSR`: the owner may write.
        const WUSR = libc::S_IWUSR;

        // Every permission bit, named or not.
        const _ = 0o7777;
    }
}

impl Mode {
    /// The permission bits of `st_mode`, its file type left out.
    #[must_use]
    pub const fn from_raw_mode(st_mode: u32) -> Self {
        Self::from_bits_truncate(st_mode & !libc::S_IFMT)
    }

    /// The bits as `st_mode` holds them.
    #[must_use]
    pub const fn as_raw_mode(self) -> u32 {
        self.bits()
    }
}

/// `S_IF*`: what kind of file a name or a descriptor is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileType {
    /// `S_IFREG`: a regular file.
    RegularFile,
    /// `S_IFDIR`: a directory.
    Directory,
    /// `S_IFLNK`: a symbolic link.
    Symlink,
    /// `S_IFIFO`: a named pipe.
    Fifo,
    /// `S_IFSOCK`: a socket.
    Socket,
    /// `S_IFCHR`: a character device.
    CharacterDevice,
    /// `S_IFBLK`: a block device.
    BlockDevice,
    /// A type bit pattern none of the above is.
    Unknown,
}

impl FileType {
    /// The type `st_mode` says.
    #[must_use]
    pub const fn from_raw_mode(st_mode: u32) -> Self {
        match st_mode & libc::S_IFMT {
            libc::S_IFREG => Self::RegularFile,
            libc::S_IFDIR => Self::Directory,
            libc::S_IFLNK => Self::Symlink,
            libc::S_IFIFO => Self::Fifo,
            libc::S_IFSOCK => Self::Socket,
            libc::S_IFCHR => Self::CharacterDevice,
            libc::S_IFBLK => Self::BlockDevice,
            _ => Self::Unknown,
        }
    }

    /// The type's bits as `st_mode` holds them: none for
    /// [`FileType::Unknown`].
    #[must_use]
    pub const fn as_raw_mode(self) -> u32 {
        match self {
            Self::RegularFile => libc::S_IFREG,
            Self::Directory => libc::S_IFDIR,
            Self::Symlink => libc::S_IFLNK,
            Self::Fifo => libc::S_IFIFO,
            Self::Socket => libc::S_IFSOCK,
            Self::CharacterDevice => libc::S_IFCHR,
            Self::BlockDevice => libc::S_IFBLK,
            Self::Unknown => 0,
        }
    }
}

bitflags! {
    /// `AT_*`: how a `*at` call treats the name it is given.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct AtFlags: u32 {
        /// `AT_SYMLINK_NOFOLLOW`: a symbolic link as the last name is
        /// itself what is asked about.
        const SYMLINK_NOFOLLOW = libc::AT_SYMLINK_NOFOLLOW as u32;
        /// `AT_SYMLINK_FOLLOW`: [`linkat`](super::linkat) links what a
        /// symbolic link as the last name leads to -- a descriptor's name
        /// in `/proc` among them.
        const SYMLINK_FOLLOW = libc::AT_SYMLINK_FOLLOW as u32;
        /// `AT_REMOVEDIR`: [`unlinkat`](super::unlinkat) removes a
        /// directory.
        const REMOVEDIR = libc::AT_REMOVEDIR as u32;
        /// `AT_EACCESS`: [`accessat`](super::accessat) asks with the
        /// effective IDs.
        const EACCESS = libc::AT_EACCESS as u32;
        /// `AT_EMPTY_PATH`: an empty name is the directory's descriptor
        /// itself, which may be any file's.
        const EMPTY_PATH = libc::AT_EMPTY_PATH as u32;
        /// `AT_STATX_DONT_SYNC`: [`statx`](super::statx) answers from what
        /// the kernel holds of the file, never asking a network or FUSE
        /// file system's server, which could make the call wait.
        const STATX_DONT_SYNC = libc::AT_STATX_DONT_SYNC as u32;
    }
}

bitflags! {
    /// `STATX_*`: the fields [`statx`](super::statx) is asked for, and
    /// those it answered.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct StatxFlags: u32 {
        /// `STATX_TYPE`: the file's type, in `stx_mode`.
        const TYPE = libc::STATX_TYPE;
        /// `STATX_INO`: the file's inode number, `stx_ino`.
        const INO = libc::STATX_INO;
        /// `STATX_BTIME`: when the file was made, `stx_btime`, where its
        /// file system keeps it.
        const BTIME = libc::STATX_BTIME;
        /// `STATX_DIOALIGN`: how I/O past the page cache is aligned,
        /// `stx_dio_mem_align` and `stx_dio_offset_align`; from Linux 6.1.
        const DIOALIGN = libc::STATX_DIOALIGN;
        /// `STATX_MNT_ID`: the identifier of the mount the file was
        /// reached through, `stx_mnt_id`, as the mount table's first field
        /// says it; from Linux 5.8.
        const MNT_ID = libc::STATX_MNT_ID;
    }
}

bitflags! {
    /// `STATX_ATTR_*`: what [`statx`](super::statx) says a file is, in
    /// `stx_attributes`, each bit told only where `stx_attributes_mask`
    /// holds it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct StatxAttributes: u64 {
        /// `STATX_ATTR_MOUNT_ROOT`: the file is the root of the mount it
        /// was reached through; from Linux 5.8.
        const MOUNT_ROOT = libc::STATX_ATTR_MOUNT_ROOT as u64;
    }
}

bitflags! {
    /// `RESOLVE_*`: how [`openat2`](super::openat2) walks a path.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct ResolveFlags: u64 {
        /// `RESOLVE_NO_MAGICLINKS`: no `/proc` link is followed.
        const NO_MAGICLINKS = libc::RESOLVE_NO_MAGICLINKS;
        /// `RESOLVE_NO_SYMLINKS`: no symbolic link is followed.
        const NO_SYMLINKS = libc::RESOLVE_NO_SYMLINKS;
        /// `RESOLVE_BENEATH`: nothing outside the directory is reached.
        const BENEATH = libc::RESOLVE_BENEATH;
        /// `RESOLVE_IN_ROOT`: the directory is the root for the walk.
        const IN_ROOT = libc::RESOLVE_IN_ROOT;
        /// `RESOLVE_NO_XDEV`: no mount point is crossed, the directory's
        /// own file system alone is walked (`EXDEV` where one would be).
        const NO_XDEV = libc::RESOLVE_NO_XDEV;
    }
}

bitflags! {
    /// `*_OK`: what [`accessat`](super::accessat) asks may be done.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Access: u32 {
        /// `R_OK`: reading.
        const READ_OK = libc::R_OK as u32;
        /// `W_OK`: writing.
        const WRITE_OK = libc::W_OK as u32;
        /// `X_OK`: executing a file, entering a directory.
        const EXEC_OK = libc::X_OK as u32;
    }
}

bitflags! {
    /// `MFD_*`: what [`memfd_create`](super::memfd_create) makes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct MemfdFlags: u32 {
        /// `MFD_ALLOW_SEALING`: seals may be added.
        const ALLOW_SEALING = libc::MFD_ALLOW_SEALING;
        /// `MFD_HUGETLB`: in huge pages, on hugetlbfs.
        const HUGETLB = libc::MFD_HUGETLB;
        /// `MFD_NOEXEC_SEAL`: made with no permission to execute, and sealed
        /// against being given one (`F_SEAL_EXEC`).
        const NOEXEC_SEAL = libc::MFD_NOEXEC_SEAL;
    }
}

bitflags! {
    /// `F_SEAL_*`: what a sealed memory file refuses from then on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct SealFlags: u32 {
        /// `F_SEAL_SEAL`: further seals.
        const SEAL = libc::F_SEAL_SEAL as u32;
        /// `F_SEAL_SHRINK`: growing smaller.
        const SHRINK = libc::F_SEAL_SHRINK as u32;
        /// `F_SEAL_GROW`: growing larger.
        const GROW = libc::F_SEAL_GROW as u32;
        /// `F_SEAL_WRITE`: writing.
        const WRITE = libc::F_SEAL_WRITE as u32;
        /// `F_SEAL_EXEC`: a change of the permissions to execute.
        const EXEC = libc::F_SEAL_EXEC as u32;

        // A set the kernel hands back keeps the bits it set.
        const _ = !0;
    }
}

bitflags! {
    /// `FALLOC_FL_*`: what [`fallocate`](super::fallocate) does to a range.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct FallocateFlags: u32 {
        /// `FALLOC_FL_KEEP_SIZE`: the file's size stays.
        const KEEP_SIZE = libc::FALLOC_FL_KEEP_SIZE as u32;
        /// `FALLOC_FL_ZERO_RANGE`: the range reads as zeros.
        const ZERO_RANGE = libc::FALLOC_FL_ZERO_RANGE as u32;
    }
}

/// `POSIX_FADV_*`: what [`fadvise`](super::fadvise) tells the kernel of
/// a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Advice {
    /// `POSIX_FADV_DONTNEED`: its pages need not stay cached.
    DontNeed,
}

impl Advice {
    /// The constant the call takes.
    pub(crate) const fn raw(self) -> libc::c_int {
        match self {
            Self::DontNeed => libc::POSIX_FADV_DONTNEED,
        }
    }
}

/// Where [`seek`](super::seek) moves a descriptor's offset to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeekFrom {
    /// `SEEK_DATA`: to the first data at or after this offset.
    Data(u64),
    /// `SEEK_HOLE`: to the first hole at or after this offset.
    Hole(u64),
    /// `SEEK_END`: to this many bytes past the end, which nought makes the
    /// file's length; the one place a DMA-BUF's descriptor moves to (a
    /// buffer's size, as `dma_buf_llseek` answers it).
    End(i64),
}

#[cfg(test)]
mod tests {
    use super::{
        Access, AtFlags, FallocateFlags, FileType, MemfdFlags, Mode, OFlags, ResolveFlags,
        SealFlags, StatxAttributes, StatxFlags,
    };

    #[test]
    fn every_flag_is_the_kernel_s_bit_for_it() {
        use linux_raw_sys::general as kernel;
        for (ours, theirs) in [
            (OFlags::WRONLY.bits(), kernel::O_WRONLY),
            (OFlags::RDWR.bits(), kernel::O_RDWR),
            (OFlags::CREATE.bits(), kernel::O_CREAT),
            (OFlags::EXCL.bits(), kernel::O_EXCL),
            (OFlags::NOCTTY.bits(), kernel::O_NOCTTY),
            (OFlags::TRUNC.bits(), kernel::O_TRUNC),
            (OFlags::NONBLOCK.bits(), kernel::O_NONBLOCK),
            (OFlags::DIRECT.bits(), kernel::O_DIRECT),
            (OFlags::DIRECTORY.bits(), kernel::O_DIRECTORY),
            (OFlags::NOFOLLOW.bits(), kernel::O_NOFOLLOW),
            (libc::O_CLOEXEC.cast_unsigned(), kernel::O_CLOEXEC),
            (OFlags::PATH.bits(), kernel::O_PATH),
            (OFlags::TMPFILE.bits(), kernel::O_TMPFILE),
            (Mode::RUSR.bits(), kernel::S_IRUSR),
            (Mode::WUSR.bits(), kernel::S_IWUSR),
            (
                AtFlags::SYMLINK_NOFOLLOW.bits(),
                kernel::AT_SYMLINK_NOFOLLOW,
            ),
            (AtFlags::SYMLINK_FOLLOW.bits(), kernel::AT_SYMLINK_FOLLOW),
            (AtFlags::REMOVEDIR.bits(), kernel::AT_REMOVEDIR),
            (AtFlags::EACCESS.bits(), kernel::AT_EACCESS),
            (AtFlags::EMPTY_PATH.bits(), kernel::AT_EMPTY_PATH),
            (StatxFlags::TYPE.bits(), kernel::STATX_TYPE),
            (StatxFlags::DIOALIGN.bits(), kernel::STATX_DIOALIGN),
            (StatxFlags::MNT_ID.bits(), kernel::STATX_MNT_ID),
            (StatxFlags::INO.bits(), kernel::STATX_INO),
            (StatxFlags::BTIME.bits(), kernel::STATX_BTIME),
            (Access::READ_OK.bits(), kernel::R_OK),
            (Access::WRITE_OK.bits(), kernel::W_OK),
            (Access::EXEC_OK.bits(), kernel::X_OK),
            (libc::MFD_CLOEXEC, kernel::MFD_CLOEXEC),
            (MemfdFlags::ALLOW_SEALING.bits(), kernel::MFD_ALLOW_SEALING),
            (MemfdFlags::HUGETLB.bits(), kernel::MFD_HUGETLB),
            (MemfdFlags::NOEXEC_SEAL.bits(), kernel::MFD_NOEXEC_SEAL),
            (SealFlags::SEAL.bits(), kernel::F_SEAL_SEAL),
            (SealFlags::SHRINK.bits(), kernel::F_SEAL_SHRINK),
            (SealFlags::GROW.bits(), kernel::F_SEAL_GROW),
            (SealFlags::WRITE.bits(), kernel::F_SEAL_WRITE),
            (SealFlags::EXEC.bits(), kernel::F_SEAL_EXEC),
            (
                FallocateFlags::KEEP_SIZE.bits(),
                kernel::FALLOC_FL_KEEP_SIZE,
            ),
            (
                FallocateFlags::ZERO_RANGE.bits(),
                kernel::FALLOC_FL_ZERO_RANGE,
            ),
        ] {
            assert_eq!(ours, theirs);
        }
        assert_eq!(OFlags::RDONLY.bits(), kernel::O_RDONLY);
        for (ours, theirs) in [
            (ResolveFlags::NO_MAGICLINKS, kernel::RESOLVE_NO_MAGICLINKS),
            (ResolveFlags::NO_SYMLINKS, kernel::RESOLVE_NO_SYMLINKS),
            (ResolveFlags::BENEATH, kernel::RESOLVE_BENEATH),
            (ResolveFlags::IN_ROOT, kernel::RESOLVE_IN_ROOT),
            (ResolveFlags::NO_XDEV, kernel::RESOLVE_NO_XDEV),
        ] {
            assert_eq!(ours.bits(), u64::from(theirs));
        }
        assert_eq!(
            StatxAttributes::MOUNT_ROOT.bits(),
            u64::from(linux_raw_sys::general::STATX_ATTR_MOUNT_ROOT)
        );
    }

    #[test]
    fn a_mode_keeps_the_permissions_and_a_file_type_the_kind() {
        let fifo = libc::S_IFIFO | 0o4750;
        assert_eq!(Mode::from_raw_mode(fifo).as_raw_mode(), 0o4750);
        assert_eq!(FileType::from_raw_mode(fifo), FileType::Fifo);
        for kind in [
            FileType::RegularFile,
            FileType::Directory,
            FileType::Symlink,
            FileType::Fifo,
            FileType::Socket,
            FileType::CharacterDevice,
            FileType::BlockDevice,
        ] {
            assert_eq!(FileType::from_raw_mode(kind.as_raw_mode() | 0o644), kind);
        }
        assert_eq!(FileType::from_raw_mode(0o644), FileType::Unknown);
        assert_eq!(FileType::Unknown.as_raw_mode(), 0);
    }

    #[test]
    fn a_set_the_kernel_hands_back_keeps_its_unnamed_bits() {
        let large = 0o100_000;
        assert_eq!(
            (OFlags::from_bits_retain(large) | OFlags::RDWR).bits(),
            large | OFlags::RDWR.bits()
        );
        assert!(SealFlags::from_bits_retain(0x20).contains(SealFlags::from_bits_retain(0x20)));
    }
}

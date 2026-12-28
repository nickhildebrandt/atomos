// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/fs/syscalls.rs`,
//! `src/backend/libc/process/syscalls.rs`; `fanotify_init`, `fanotify_mark`,
//! `name_to_handle_at` and the requests `FICLONERANGE`, `FS_IOC_FIEMAP`,
//! `FBIOPUT_CON2FBMAP`, `VT_OPENQRY` and `FIONREAD` are atomos's own.
//!
//! The file system's calls: names, descriptors, status, attributes. A
//! `directory` a call takes is an open descriptor, open for the borrow
//! `fs::Directory` holds, or `AT_FDCWD`, which names no descriptor: SC-2
//! for the directory wherever a call below names it.

use std::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd, RawFd};

use atomos_syscall_process::Errno;

use super::{checked, checked_long, counted, owned, returned, zeroed};

/// `symlinkat(2)`.
pub(crate) fn symlinkat(target: &CStr, directory: RawFd, path: &CStr) -> Result<(), Errno> {
    // SAFETY: SC-1 for both strings, SC-2 for the directory as the module says.
    checked(unsafe { libc::symlinkat(target.as_ptr(), directory, path.as_ptr()) }).map(drop)
}

/// `readlinkat(2)`, into `target`: the bytes the call wrote, no NUL among
/// them, the whole target only where they do not fill `target`.
pub(crate) fn readlinkat(directory: RawFd, path: &CStr, target: &mut [u8]) -> Result<usize, Errno> {
    // SAFETY: SC-1 for the path, SC-2 for the directory as the module says;
    // SC-3 -- the buffer and its length.
    let length = counted(unsafe {
        libc::readlinkat(
            directory,
            path.as_ptr(),
            target.as_mut_ptr().cast(),
            target.len(),
        )
    })?;
    Ok(length.min(target.len()))
}

/// `faccessat(2)`.
pub(crate) fn faccessat(
    directory: RawFd,
    path: &CStr,
    access: u32,
    flags: u32,
) -> Result<(), Errno> {
    // SAFETY: SC-1 for the path, SC-2 for the directory as the module says.
    checked(unsafe {
        libc::faccessat(
            directory,
            path.as_ptr(),
            access.cast_signed(),
            flags.cast_signed(),
        )
    })
    .map(drop)
}

/// `fchmodat2(2)`, through `syscall(2)`: glibc has no function of its own
/// for it, and its `fchmodat` answers a flag the kernel's older call lacks
/// by an emulation of its own, where this answers `ENOSYS`.
pub(crate) fn fchmodat2(directory: RawFd, path: &CStr, mode: u32, flags: u32) -> Result<(), Errno> {
    // SAFETY: SC-1 for the path, SC-2 for the directory as the module says;
    // SC-16 for the mode and the flags, integers the kernel checks.
    checked_long(unsafe {
        libc::syscall(libc::SYS_fchmodat2, directory, path.as_ptr(), mode, flags)
    })
    .map(drop)
}

/// `fchownat(2)`: `u32::MAX`, `(uid_t) -1`, for an ID left as it is.
pub(crate) fn fchownat(
    directory: RawFd,
    path: &CStr,
    owner: u32,
    group: u32,
    flags: u32,
) -> Result<(), Errno> {
    // SAFETY: SC-1 for the path, SC-2 for the directory as the module says;
    // SC-16 for the IDs and the flags, integers the kernel checks.
    checked(unsafe { libc::fchownat(directory, path.as_ptr(), owner, group, flags.cast_signed()) })
        .map(drop)
}

/// `fstatat(2)`.
pub(crate) fn fstatat(directory: RawFd, path: &CStr, flags: u32) -> Result<libc::stat, Errno> {
    let mut status: libc::stat = zeroed();
    // SAFETY: SC-1 for the path, SC-2 for the directory as the module says;
    // SC-4 -- a `struct stat` the call writes, read only once it succeeded.
    checked(unsafe {
        libc::fstatat(
            directory,
            path.as_ptr(),
            &raw mut status,
            flags.cast_signed(),
        )
    })?;
    Ok(status)
}

/// `fstat(2)`.
pub(crate) fn fstat(file: BorrowedFd<'_>) -> Result<libc::stat, Errno> {
    let mut status: libc::stat = zeroed();
    // SAFETY: SC-2, SC-4 as `fstatat`.
    checked(unsafe { libc::fstat(file.as_raw_fd(), &raw mut status) })?;
    Ok(status)
}

/// `statx(2)`, the fields `mask` asks for.
pub(crate) fn statx(
    directory: RawFd,
    path: &CStr,
    flags: u32,
    mask: u32,
) -> Result<libc::statx, Errno> {
    let mut status: libc::statx = zeroed();
    // SAFETY: SC-1 for the path, SC-2 for the directory as the module says;
    // SC-4 -- a `struct statx` the call writes, glibc's declaration of the
    // kernel's 256 bytes (`fs`'s tests hold the size), read only once it
    // succeeded.
    checked(unsafe {
        libc::statx(
            directory,
            path.as_ptr(),
            flags.cast_signed(),
            mask,
            &raw mut status,
        )
    })?;
    Ok(status)
}

/// `statfs(2)`.
pub(crate) fn statfs(path: &CStr) -> Result<libc::statfs, Errno> {
    let mut status: libc::statfs = zeroed();
    // SAFETY: SC-1; SC-4 -- a `struct statfs` the call writes.
    checked(unsafe { libc::statfs(path.as_ptr(), &raw mut status) })?;
    Ok(status)
}

/// The two words of a file system's identifier (`fsid_t`), which `libc`
/// declares with its field private.
pub(crate) fn fsid_words(fsid: libc::fsid_t) -> [libc::c_int; 2] {
    // SAFETY: SC-4 -- `fsid_t` is the C library's `struct { int __val[2]; }`:
    // two `int`s and nothing else, the size of `[c_int; 2]`, which
    // `transmute` checks; every pair of integers is a value of both.
    unsafe { std::mem::transmute::<libc::fsid_t, [libc::c_int; 2]>(fsid) }
}

/// `statvfs(3)`.
pub(crate) fn statvfs(path: &CStr) -> Result<libc::statvfs, Errno> {
    let mut status: libc::statvfs = zeroed();
    // SAFETY: SC-1; SC-4 -- a `struct statvfs` the call writes.
    checked(unsafe { libc::statvfs(path.as_ptr(), &raw mut status) })?;
    Ok(status)
}

/// `fstatvfs(3)`.
pub(crate) fn fstatvfs(file: BorrowedFd<'_>) -> Result<libc::statvfs, Errno> {
    let mut status: libc::statvfs = zeroed();
    // SAFETY: SC-2; SC-4 as `statvfs`.
    checked(unsafe { libc::fstatvfs(file.as_raw_fd(), &raw mut status) })?;
    Ok(status)
}

/// `fcntl(2)` with a command that takes no argument or an integer: the
/// status flags, the seals added, the descriptor flags.
pub(crate) fn fcntl(
    file: BorrowedFd<'_>,
    command: libc::c_int,
    argument: libc::c_int,
) -> Result<libc::c_int, Errno> {
    // SAFETY: SC-2; the commands this crate passes (`F_GETFL`, `F_SETFL`,
    // `F_GETFD`, `F_ADD_SEALS`) take an integer or nothing,
    // and none reads or writes memory of ours.
    checked(unsafe { libc::fcntl(file.as_raw_fd(), command, argument) })
}

/// `lseek(2)`.
pub(crate) fn lseek(file: BorrowedFd<'_>, offset: i64, whence: libc::c_int) -> Result<u64, Errno> {
    // SAFETY: SC-2; integers only.
    let returned = unsafe { libc::lseek64(file.as_raw_fd(), offset, whence) };
    u64::try_from(returned).map_err(|_| Errno::last())
}

/// `fallocate(2)`.
pub(crate) fn fallocate(
    file: BorrowedFd<'_>,
    mode: u32,
    offset: i64,
    length: i64,
) -> Result<(), Errno> {
    // SAFETY: SC-2; integers only.
    checked(unsafe { libc::fallocate64(file.as_raw_fd(), mode.cast_signed(), offset, length) })
        .map(drop)
}

/// `posix_fadvise(2)`, which returns its error number rather than setting
/// `errno`.
pub(crate) fn fadvise(
    file: BorrowedFd<'_>,
    offset: i64,
    length: i64,
    advice: libc::c_int,
) -> Result<(), Errno> {
    // SAFETY: SC-2; integers only.
    returned(unsafe { libc::posix_fadvise64(file.as_raw_fd(), offset, length, advice) })
}

/// `copy_file_range(2)`, from and to the offsets given, each moved on by
/// what was copied; the descriptors' own offsets stay.
pub(crate) fn copy_file_range(
    from: BorrowedFd<'_>,
    from_offset: &mut i64,
    to: BorrowedFd<'_>,
    to_offset: &mut i64,
    length: usize,
) -> Result<usize, Errno> {
    // SAFETY: SC-2 for both descriptors; each offset is a valid, exclusive
    // `loff_t` of ours for the whole call, which the kernel reads and
    // writes back and keeps no pointer to.
    counted(unsafe {
        libc::copy_file_range(
            from.as_raw_fd(),
            from_offset,
            to.as_raw_fd(),
            to_offset,
            length,
            0,
        )
    })
}

/// `ioctl(FICLONE)`: `to` made to share `from`'s blocks.
pub(crate) fn ioctl_ficlone(to: BorrowedFd<'_>, from: BorrowedFd<'_>) -> Result<(), Errno> {
    // SAFETY: SC-2 for both; SC-7 -- `FICLONE` is defined with the source
    // descriptor as its argument, an integer, and reads no memory.
    checked(unsafe { libc::ioctl(to.as_raw_fd(), libc::FICLONE, from.as_raw_fd()) }).map(drop)
}

/// `ioctl(FICLONERANGE)`: `length` bytes of `to` at `to_offset` made to
/// share `from`'s blocks at `from_offset`.
pub(crate) fn ioctl_ficlonerange(
    to: BorrowedFd<'_>,
    to_offset: u64,
    from: BorrowedFd<'_>,
    from_offset: u64,
    length: u64,
) -> Result<(), Errno> {
    let range = libc::file_clone_range {
        src_fd: i64::from(from.as_raw_fd()),
        src_offset: from_offset,
        src_length: length,
        dest_offset: to_offset,
    };
    // SAFETY: SC-2 for both; SC-4 and SC-7 -- `FICLONERANGE` is defined
    // with a `struct file_clone_range` the kernel only reads, libc's,
    // borrowed for the call.
    checked(unsafe { libc::ioctl(to.as_raw_fd(), libc::FICLONERANGE, &raw const range) }).map(drop)
}

/// The kernel's `struct fiemap_extent` (`include/uapi/linux/fiemap.h`),
/// which `libc` does not declare: one extent of a file as `FS_IOC_FIEMAP`
/// writes it (SC-4).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct FileExtent {
    /// Where in the file it begins, in bytes.
    pub(crate) logical: u64,
    /// Where on its disk.
    pub(crate) physical: u64,
    /// How long it is, in bytes.
    pub(crate) length: u64,
    reserved64: [u64; 2],
    /// `FIEMAP_EXTENT_*`.
    pub(crate) flags: u32,
    reserved: [u32; 3],
}

/// How many extents one `FS_IOC_FIEMAP` asks for.
pub(crate) const EXTENTS_AT_ONCE: u32 = 32;

/// The kernel's `struct fiemap` (`include/uapi/linux/fiemap.h`), which
/// `libc` does not declare, with room for [`EXTENTS_AT_ONCE`] extents after
/// it (SC-4).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ExtentMap {
    /// Where in the file the extents asked for begin, in bytes.
    pub(crate) start: u64,
    /// How far they reach.
    pub(crate) length: u64,
    /// `FIEMAP_FLAG_*`.
    pub(crate) flags: u32,
    /// How many extents the kernel wrote.
    pub(crate) mapped: u32,
    /// How many there is room for: [`EXTENTS_AT_ONCE`].
    pub(crate) count: u32,
    reserved: u32,
    /// The extents written.
    pub(crate) extents: [FileExtent; EXTENTS_AT_ONCE as usize],
}

/// `FS_IOC_FIEMAP`, `include/uapi/linux/fs.h`: `_IOWR('f', 11, struct
/// fiemap)`, the header's 32 bytes.
const FS_IOC_FIEMAP: libc::Ioctl = 0xC020_660B;

/// `ioctl(FS_IOC_FIEMAP)`: the extents of `file` among the `length` bytes
/// from `start`, as many as [`EXTENTS_AT_ONCE`], asked with `flags`.
pub(crate) fn ioctl_fiemap(
    file: BorrowedFd<'_>,
    start: u64,
    length: u64,
    flags: u32,
) -> Result<ExtentMap, Errno> {
    let mut map = ExtentMap {
        start,
        length,
        flags,
        count: EXTENTS_AT_ONCE,
        ..ExtentMap::default()
    };
    // SAFETY: SC-2; SC-4 -- the kernel's structures, declared above and
    // held to their sizes by `fs`'s tests, borrowed for the call; SC-7 --
    // `FS_IOC_FIEMAP` is defined with a pointer to `struct fiemap`, which
    // it is handed, and writes at most `fm_extent_count` extents after it,
    // the room `map` has.
    checked(unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            FS_IOC_FIEMAP,
            std::ptr::from_mut(&mut map),
        )
    })?;
    Ok(map)
}

/// The kernel's `struct fb_con2fbmap` (`include/uapi/linux/fb.h`), which
/// `libc` does not declare: a virtual console, numbered from 1, and the
/// framebuffer it is to be drawn on (SC-4).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConsoleMap {
    /// The virtual console, 1 to 63.
    pub(crate) console: u32,
    /// The framebuffer's number, `fb<n>`.
    pub(crate) framebuffer: u32,
}

/// `FBIOPUT_CON2FBMAP`, `include/uapi/linux/fb.h`: an old request number
/// of its own, not one `_IOW` makes.
const FBIOPUT_CON2FBMAP: libc::Ioctl = 0x4610;

/// `ioctl(FBIOPUT_CON2FBMAP)`: a virtual console drawn on a framebuffer,
/// asked of a framebuffer device.
pub(crate) fn ioctl_fbioput_con2fbmap(
    device: BorrowedFd<'_>,
    map: &ConsoleMap,
) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 -- the kernel's structure, declared above and held
    // to its size by `fs`'s tests, borrowed for the call, which reads it
    // and writes nothing; SC-7 -- `FBIOPUT_CON2FBMAP` is defined with a
    // pointer to `struct fb_con2fbmap`, which it is handed.
    checked(unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            FBIOPUT_CON2FBMAP,
            std::ptr::from_ref(map),
        )
    })
    .map(drop)
}

/// The `ioctl` requests defined with a pointer to an `int` the kernel
/// writes, the only ones [`ioctl_int`] makes (SC-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IntRequest {
    /// `BLKSSZGET`: a block device's logical block size.
    BlockSize,
    /// `VT_OPENQRY`: the first virtual console no process has open.
    FreeConsole,
    /// `SIOCOUTQ`: what a socket wrote that its peer has not taken yet.
    Unsent,
    /// `FIONREAD`: the bytes waiting to be read.
    Waiting,
    /// `FS_IOC_GETFLAGS`: an inode's flags. Declared with a `long`, read
    /// and written by the kernel as an `int` (`fs/ioctl.c`'s
    /// `ioctl_getflags`, which `put_user`s an `unsigned int`).
    InodeFlags,
}

/// `VT_OPENQRY` of `linux/vt.h`, which the `libc` crate does not name.
const VT_OPENQRY: libc::Ioctl = 0x5600;

/// `ioctl(2)` of a request that writes an `int`, the `int` it wrote, which
/// every such request this crate names says no negative of.
pub(crate) fn ioctl_int(file: BorrowedFd<'_>, request: IntRequest) -> Result<u32, Errno> {
    let request = match request {
        IntRequest::BlockSize => libc::BLKSSZGET,
        IntRequest::FreeConsole => VT_OPENQRY,
        // `SIOCOUTQ` is `TIOCOUTQ` (`linux/sockios.h`), the name the
        // `libc` crate has.
        IntRequest::Unsent => libc::TIOCOUTQ,
        IntRequest::Waiting => libc::FIONREAD,
        IntRequest::InodeFlags => libc::FS_IOC_GETFLAGS,
    };
    let mut answer: libc::c_int = 0;
    // SAFETY: SC-2; SC-7 -- each request `IntRequest` names is defined with
    // a pointer to an `int` the kernel writes, here one borrowed for the
    // call alone.
    checked(unsafe { libc::ioctl(file.as_raw_fd(), request, &raw mut answer) })?;
    u32::try_from(answer).map_err(|_| Errno::INVAL)
}

/// `ioctl(FS_IOC_SETFLAGS)`: an inode's flags set to `flags`.
pub(crate) fn ioctl_setflags(file: BorrowedFd<'_>, flags: u32) -> Result<(), Errno> {
    let flags = libc::c_int::from_ne_bytes(flags.to_ne_bytes());
    // SAFETY: SC-2; SC-7 -- `FS_IOC_SETFLAGS` is declared with a pointer to
    // a `long`, which the kernel reads as an `int` (`fs/ioctl.c`'s
    // `ioctl_setflags`, `get_user` of an `unsigned int`), here one borrowed
    // for the call alone and never written.
    checked(unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_SETFLAGS, &raw const flags) })
        .map(drop)
}

/// `ioctl(VT_ACTIVATE)`: the virtual console `number` brought to the
/// front, asked of a console. The attacker's, for
/// crates/atomos-testkit/tests/console_race.rs alone (ci/owners.tsv).
pub(crate) fn ioctl_vt_activate(
    console: BorrowedFd<'_>,
    number: libc::c_ulong,
) -> Result<(), Errno> {
    /// `VT_ACTIVATE` of `linux/vt.h`, which the `libc` crate does not name.
    const VT_ACTIVATE: libc::Ioctl = 0x5606;
    // SAFETY: SC-2; SC-7 -- `VT_ACTIVATE` is defined with the console's
    // number as its argument: an integer, which the kernel reads as a
    // value, never as an address, so there is no pointer it writes through
    // (SC-16; the coordinator's ruling D-20261227-1526-33).
    checked(unsafe { libc::ioctl(console.as_raw_fd(), VT_ACTIVATE, number) }).map(drop)
}

/// `ioctl(TIOCNOTTY)`: the caller's controlling terminal given up, asked
/// of a terminal. The attacker's, for
/// crates/atomos-testkit/tests/console_race.rs alone (ci/owners.tsv).
pub(crate) fn ioctl_tiocnotty(terminal: BorrowedFd<'_>) -> Result<(), Errno> {
    /// `TIOCNOTTY` of `asm-generic/ioctls.h`.
    const TIOCNOTTY: libc::Ioctl = libc::TIOCNOTTY;
    // SAFETY: SC-2; SC-7 -- `TIOCNOTTY` is defined with no argument: the
    // kernel reads none, so there is no pointer it writes through (SC-16;
    // the coordinator's ruling D-20261227-1526-33).
    checked(unsafe { libc::ioctl(terminal.as_raw_fd(), TIOCNOTTY) }).map(drop)
}

/// `memfd_create(2)`.
pub(crate) fn memfd_create(name: &CStr, flags: u32) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-1, SC-5.
    owned(unsafe { libc::memfd_create(name.as_ptr(), flags) })
}

/// `getxattr(2)`, or `lgetxattr(2)` where `link` is set, into `value`.
pub(crate) fn getxattr(
    path: &CStr,
    name: &CStr,
    value: &mut [u8],
    link: bool,
) -> Result<usize, Errno> {
    let call = if link {
        libc::lgetxattr
    } else {
        libc::getxattr
    };
    // SAFETY: SC-1 for both strings; SC-3 -- the buffer and its length.
    // An empty one is the question how long the value is, which the call
    // answers without writing.
    let length = counted(unsafe {
        call(
            path.as_ptr(),
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    })?;
    Ok(if value.is_empty() {
        length
    } else {
        length.min(value.len())
    })
}

/// `listxattr(2)`, or `llistxattr(2)` where `link` is set, into `names`.
pub(crate) fn listxattr(path: &CStr, names: &mut [u8], link: bool) -> Result<usize, Errno> {
    let call = if link {
        libc::llistxattr
    } else {
        libc::listxattr
    };
    // SAFETY: SC-1; SC-3 -- the buffer and its length; an empty one is the
    // question how long the list is, which the call answers without
    // writing.
    let length = counted(unsafe { call(path.as_ptr(), names.as_mut_ptr().cast(), names.len()) })?;
    Ok(if names.is_empty() {
        length
    } else {
        length.min(names.len())
    })
}

/// `setxattr(2)`, or `lsetxattr(2)` where `link` is set.
pub(crate) fn setxattr(path: &CStr, name: &CStr, value: &[u8], link: bool) -> Result<(), Errno> {
    let call = if link {
        libc::lsetxattr
    } else {
        libc::setxattr
    };
    // SAFETY: SC-1 for both strings; the value is a slice the call reads
    // and is told the length of.
    checked(unsafe {
        call(
            path.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    })
    .map(drop)
}

/// `removexattr(2)`, or `lremovexattr(2)` where `link` is set.
pub(crate) fn removexattr(path: &CStr, name: &CStr, link: bool) -> Result<(), Errno> {
    let call = if link {
        libc::lremovexattr
    } else {
        libc::removexattr
    };
    // SAFETY: SC-1 for both strings.
    checked(unsafe { call(path.as_ptr(), name.as_ptr()) }).map(drop)
}

/// `fgetxattr(2)` of the file `file` is open on, into `value`.
pub(crate) fn fgetxattr(
    file: BorrowedFd<'_>,
    name: &CStr,
    value: &mut [u8],
) -> Result<usize, Errno> {
    // SAFETY: SC-2; SC-1 for the name; SC-3 -- the buffer and its length.
    // An empty one is the question how long the value is, which the call
    // answers without writing.
    let length = counted(unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    })?;
    Ok(if value.is_empty() {
        length
    } else {
        length.min(value.len())
    })
}

/// `flistxattr(2)` of the file `file` is open on, into `names`.
pub(crate) fn flistxattr(file: BorrowedFd<'_>, names: &mut [u8]) -> Result<usize, Errno> {
    // SAFETY: SC-2; SC-3 -- the buffer and its length; an empty one is the
    // question how long the list is, which the call answers without
    // writing.
    let length = counted(unsafe {
        libc::flistxattr(file.as_raw_fd(), names.as_mut_ptr().cast(), names.len())
    })?;
    Ok(if names.is_empty() {
        length
    } else {
        length.min(names.len())
    })
}

/// `fsetxattr(2)` of the file `file` is open on.
pub(crate) fn fsetxattr(file: BorrowedFd<'_>, name: &CStr, value: &[u8]) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-1 for the name; SC-18 -- the value, read and told
    // its length.
    checked(unsafe {
        libc::fsetxattr(
            file.as_raw_fd(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    })
    .map(drop)
}

/// `fremovexattr(2)` of the file `file` is open on.
pub(crate) fn fremovexattr(file: BorrowedFd<'_>, name: &CStr) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-1 for the name.
    checked(unsafe { libc::fremovexattr(file.as_raw_fd(), name.as_ptr()) }).map(drop)
}

/// `inotify_init1(2)`.
#[expect(
    clippy::disallowed_methods,
    reason = "the kernel's call beneath atomos_syscall::fs::inotify::init (ci/owners.tsv)"
)]
pub(crate) fn inotify_init1(flags: u32) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-5; the flags are an integer.
    owned(unsafe { libc::inotify_init1(flags.cast_signed()) })
}

/// `inotify_add_watch(2)`.
pub(crate) fn inotify_add_watch(
    inotify: BorrowedFd<'_>,
    path: &CStr,
    mask: u32,
) -> Result<i32, Errno> {
    // SAFETY: SC-2, SC-1.
    checked(unsafe { libc::inotify_add_watch(inotify.as_raw_fd(), path.as_ptr(), mask) })
}

/// `inotify_rm_watch(2)`.
pub(crate) fn inotify_rm_watch(inotify: BorrowedFd<'_>, watch: i32) -> Result<(), Errno> {
    // SAFETY: SC-2; the watch is an integer the kernel checks.
    checked(unsafe { libc::inotify_rm_watch(inotify.as_raw_fd(), watch) }).map(drop)
}

/// `fanotify_init(2)`.
#[expect(
    clippy::disallowed_methods,
    reason = "the kernel's call beneath atomos_syscall::fs::fanotify::init (ci/owners.tsv)"
)]
pub(crate) fn fanotify_init(flags: u32, event_flags: u32) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-16; SC-5 for what it returns.
    owned(unsafe { libc::fanotify_init(flags, event_flags) })
}

/// `fanotify_mark(2)` of the file `target` is open on: the name is null,
/// which the call takes as "the descriptor's own file".
pub(crate) fn fanotify_mark(
    fanotify: BorrowedFd<'_>,
    flags: u32,
    mask: u64,
    target: BorrowedFd<'_>,
) -> Result<(), Errno> {
    // SAFETY: SC-2 for both descriptors; the name is a null pointer, which
    // the call documents as "mark `target` itself" and never reads; the
    // flags and the mask are integers the kernel checks.
    checked(unsafe {
        libc::fanotify_mark(
            fanotify.as_raw_fd(),
            flags,
            mask,
            target.as_raw_fd(),
            std::ptr::null(),
        )
    })
    .map(drop)
}

/// The most bytes a file handle has (`MAX_HANDLE_SZ`).
pub(crate) const HANDLE_BYTES: usize = 128;

/// `struct file_handle` with room for the longest handle: the header the C
/// library declares, then [`HANDLE_BYTES`] bytes for `f_handle`, its
/// flexible array.
#[repr(C)]
pub(crate) struct Handle {
    /// `handle_bytes`: told the room before the call, the handle's length
    /// after it.
    pub(crate) length: u32,
    /// `handle_type`.
    pub(crate) kind: i32,
    /// `f_handle`.
    pub(crate) bytes: [u8; HANDLE_BYTES],
}

/// `name_to_handle_at(2)` of the file `file` is open on (`AT_EMPTY_PATH`,
/// the name empty): its handle, and the identifier of the mount it was
/// reached through. `flags` are `AT_*` beside `AT_EMPTY_PATH`.
pub(crate) fn name_to_handle_at(file: BorrowedFd<'_>, flags: u32) -> Result<(Handle, i32), Errno> {
    let mut handle = Handle {
        length: u32::try_from(HANDLE_BYTES).map_err(|_| Errno::INVAL)?,
        kind: 0,
        bytes: [0; HANDLE_BYTES],
    };
    let mut mount: libc::c_int = 0;
    // SAFETY: SC-2; SC-1 -- the empty name, which `AT_EMPTY_PATH` takes as
    // the descriptor's own file; SC-4 -- `Handle` is `struct file_handle`'s
    // header, as `repr(C)` lays it out (`fs::handle`'s tests hold the
    // offsets to the C library's), followed by the room its
    // `handle_bytes` tells the kernel, which writes no further; the mount's
    // identifier is an integer the call writes.
    checked(unsafe {
        libc::name_to_handle_at(
            file.as_raw_fd(),
            c"".as_ptr(),
            (&raw mut handle).cast::<libc::file_handle>(),
            &raw mut mount,
            (flags | libc::AT_EMPTY_PATH.cast_unsigned()).cast_signed(),
        )
    })?;
    Ok((handle, mount))
}

/// `getdents64(2)`, through `syscall(2)`: the directory's next entries, as
/// the kernel writes them, into `buffer`.
pub(crate) fn getdents64(directory: BorrowedFd<'_>, buffer: &mut [u8]) -> Result<usize, Errno> {
    // SAFETY: SC-2; SC-3 -- the buffer and its length.
    let returned = checked_long(unsafe {
        libc::syscall(
            libc::SYS_getdents64,
            directory.as_raw_fd(),
            buffer.as_mut_ptr(),
            buffer.len(),
        )
    })?;
    Ok(usize::try_from(returned).unwrap_or(0).min(buffer.len()))
}

/// `chdir(2)`.
pub(crate) fn chdir(path: &CStr) -> Result<(), Errno> {
    // SAFETY: SC-1.
    checked(unsafe { libc::chdir(path.as_ptr()) }).map(drop)
}

/// `chroot(2)`.
pub(crate) fn chroot(path: &CStr) -> Result<(), Errno> {
    // SAFETY: SC-1.
    checked(unsafe { libc::chroot(path.as_ptr()) }).map(drop)
}

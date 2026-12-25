// SPDX-License-Identifier: Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend (`backend/libc/fs`) by Dan
// Gohman and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md).

//! The file system's calls: names, descriptors, status, attributes.

use std::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd, RawFd};

use atomos_syscall_process::Errno;

use super::{checked, checked_long, counted, owned, zeroed};

/// `openat(2)`. `directory` is an open descriptor or `AT_FDCWD`, as
/// `fs::Directory` alone makes it.
pub(crate) fn openat(
    directory: RawFd,
    path: &CStr,
    flags: u32,
    mode: u32,
) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-1 for the path, SC-2 for the directory (open for the
    // borrow `fs::Directory` holds, or `AT_FDCWD`, which names no
    // descriptor), SC-5 for what it returns; the flags and the mode are
    // integers the kernel checks.
    owned(unsafe {
        libc::openat(
            directory,
            path.as_ptr(),
            flags.cast_signed(),
            libc::c_uint::from(mode),
        )
    })
}

/// `mkdirat(2)`.
pub(crate) fn mkdirat(directory: RawFd, path: &CStr, mode: u32) -> Result<(), Errno> {
    // SAFETY: SC-1 and SC-2 as `openat`; the mode is an integer.
    checked(unsafe { libc::mkdirat(directory, path.as_ptr(), mode) }).map(drop)
}

/// `mknodat(2)`.
pub(crate) fn mknodat(directory: RawFd, path: &CStr, mode: u32, device: u64) -> Result<(), Errno> {
    // SAFETY: SC-1 and SC-2 as `openat`; the mode and the device are
    // integers.
    checked(unsafe { libc::mknodat(directory, path.as_ptr(), mode, device) }).map(drop)
}

/// `symlinkat(2)`.
pub(crate) fn symlinkat(target: &CStr, directory: RawFd, path: &CStr) -> Result<(), Errno> {
    // SAFETY: SC-1 for both strings, SC-2 as `openat`.
    checked(unsafe { libc::symlinkat(target.as_ptr(), directory, path.as_ptr()) }).map(drop)
}

/// `readlinkat(2)`, into `target`: the bytes the call wrote, no NUL among
/// them, the whole target only where they do not fill `target`.
pub(crate) fn readlinkat(directory: RawFd, path: &CStr, target: &mut [u8]) -> Result<usize, Errno> {
    // SAFETY: SC-1 and SC-2 as `openat`; SC-3 -- the buffer and its length.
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

/// `linkat(2)`.
pub(crate) fn linkat(
    from_directory: RawFd,
    from: &CStr,
    to_directory: RawFd,
    to: &CStr,
    flags: u32,
) -> Result<(), Errno> {
    // SAFETY: SC-1 for both paths, SC-2 for both directories as `openat`.
    checked(unsafe {
        libc::linkat(
            from_directory,
            from.as_ptr(),
            to_directory,
            to.as_ptr(),
            flags.cast_signed(),
        )
    })
    .map(drop)
}

/// `unlinkat(2)`.
pub(crate) fn unlinkat(directory: RawFd, path: &CStr, flags: u32) -> Result<(), Errno> {
    // SAFETY: SC-1 and SC-2 as `openat`.
    checked(unsafe { libc::unlinkat(directory, path.as_ptr(), flags.cast_signed()) }).map(drop)
}

/// `renameat2(2)`.
pub(crate) fn renameat2(
    from_directory: RawFd,
    from: &CStr,
    to_directory: RawFd,
    to: &CStr,
    flags: u32,
) -> Result<(), Errno> {
    // SAFETY: SC-1 for both paths, SC-2 for both directories as `openat`.
    checked(unsafe {
        libc::renameat2(
            from_directory,
            from.as_ptr(),
            to_directory,
            to.as_ptr(),
            flags,
        )
    })
    .map(drop)
}

/// `faccessat(2)`.
pub(crate) fn faccessat(
    directory: RawFd,
    path: &CStr,
    access: u32,
    flags: u32,
) -> Result<(), Errno> {
    // SAFETY: SC-1 and SC-2 as `openat`.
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

/// `utimensat(2)`.
pub(crate) fn utimensat(
    directory: RawFd,
    path: &CStr,
    times: &[libc::timespec; 2],
    flags: u32,
) -> Result<(), Errno> {
    // SAFETY: SC-1 and SC-2 as `openat`; SC-4 -- the two `timespec`s the
    // call reads, borrowed for it.
    checked(unsafe {
        libc::utimensat(
            directory,
            path.as_ptr(),
            times.as_ptr(),
            flags.cast_signed(),
        )
    })
    .map(drop)
}

/// `fstatat(2)`.
pub(crate) fn fstatat(directory: RawFd, path: &CStr, flags: u32) -> Result<libc::stat, Errno> {
    let mut status: libc::stat = zeroed();
    // SAFETY: SC-1 and SC-2 as `openat`; SC-4 -- a `struct stat` the call
    // writes, read only once it succeeded.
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
    // SAFETY: SC-1 and SC-2 as `openat`; SC-4 -- a `struct statx` the call
    // writes, glibc's declaration of the kernel's 256 bytes (`fs`'s tests
    // hold the size), read only once it succeeded.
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

/// `fstatfs(2)`.
pub(crate) fn fstatfs(file: BorrowedFd<'_>) -> Result<libc::statfs, Errno> {
    let mut status: libc::statfs = zeroed();
    // SAFETY: SC-2; SC-4 as `statfs`.
    checked(unsafe { libc::fstatfs(file.as_raw_fd(), &raw mut status) })?;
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

/// `syncfs(2)`.
pub(crate) fn syncfs(file: BorrowedFd<'_>) -> Result<(), Errno> {
    // SAFETY: SC-2; no other argument.
    checked(unsafe { libc::syncfs(file.as_raw_fd()) }).map(drop)
}

/// `fcntl(2)` with a command that takes no argument or an integer: the
/// status flags, the seals, the descriptor flags.
pub(crate) fn fcntl(
    file: BorrowedFd<'_>,
    command: libc::c_int,
    argument: libc::c_int,
) -> Result<libc::c_int, Errno> {
    // SAFETY: SC-2; the commands this crate passes (`F_GETFL`, `F_SETFL`,
    // `F_GETFD`, `F_ADD_SEALS`, `F_GET_SEALS`) take an integer or nothing,
    // and none reads or writes memory of ours.
    checked(unsafe { libc::fcntl(file.as_raw_fd(), command, argument) })
}

/// `F_SETOWN_EX` of `fcntl(2)`: glibc's header declares it, and `libc`
/// does not; the kernel's number (`include/uapi/asm-generic/fcntl.h`),
/// held to it by `fs::descriptor`'s tests.
pub(crate) const F_SETOWN_EX: libc::c_int = 15;

/// `F_OWNER_TID`: the owner [`FOwnerEx`] names is one thread.
pub(crate) const F_OWNER_TID: libc::c_int = 0;

/// `struct f_owner_ex` of `include/uapi/asm-generic/fcntl.h`, field for
/// field: whom an open file's signals are sent to. Held to the kernel's
/// layout by `fs::descriptor`'s tests.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FOwnerEx {
    /// `type`: `F_OWNER_TID`, `F_OWNER_PID` or `F_OWNER_PGRP`.
    pub(crate) kind: libc::c_int,
    /// `pid`: the thread's, the process's or the group's ID.
    pub(crate) pid: libc::pid_t,
}

/// `fcntl(F_SETOWN_EX)`: the signals of `file`'s readiness sent to `owner`.
pub(crate) fn fcntl_setown_ex(file: BorrowedFd<'_>, owner: &FOwnerEx) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 as `struct f_owner_ex`, which the kernel only reads.
    checked(unsafe { libc::fcntl(file.as_raw_fd(), F_SETOWN_EX, std::ptr::from_ref(owner)) })
        .map(drop)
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
    match unsafe { libc::posix_fadvise64(file.as_raw_fd(), offset, length, advice) } {
        0 => Ok(()),
        number => Err(Errno::from_raw_os_error(number)),
    }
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
    /// `FIONREAD`: the bytes waiting to be read. The tests' request, on a
    /// pipe any process may make, where only a block device answers the
    /// other: the answer is read the same way for both.
    #[cfg(test)]
    Waiting,
}

/// `VT_OPENQRY` of `linux/vt.h`, which the `libc` crate does not name.
const VT_OPENQRY: libc::Ioctl = 0x5600;

/// `ioctl(2)` of a request that writes an `int`, the `int` it wrote, which
/// every such request this crate names says no negative of.
pub(crate) fn ioctl_int(file: BorrowedFd<'_>, request: IntRequest) -> Result<u32, Errno> {
    let request = match request {
        IntRequest::BlockSize => libc::BLKSSZGET,
        IntRequest::FreeConsole => VT_OPENQRY,
        #[cfg(test)]
        IntRequest::Waiting => libc::FIONREAD,
    };
    let mut answer: libc::c_int = 0;
    // SAFETY: SC-2; SC-7 -- each request `IntRequest` names is defined with
    // a pointer to an `int` the kernel writes, here one borrowed for the
    // call alone.
    checked(unsafe { libc::ioctl(file.as_raw_fd(), request, &raw mut answer) })?;
    u32::try_from(answer).map_err(|_| Errno::INVAL)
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

/// `inotify_init1(2)`.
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

/// `fanotify_init(2)`.
pub(crate) fn fanotify_init(flags: u32, event_flags: u32) -> Result<OwnedFd, Errno> {
    // SAFETY: integers only; SC-5 for what it returns.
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

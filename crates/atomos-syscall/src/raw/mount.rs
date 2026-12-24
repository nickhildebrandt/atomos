// SPDX-License-Identifier: Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend (`backend/libc/mount`) by
// Dan Gohman and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md).

//! Mounting and unmounting, by mount(2) and by the kernel's newer calls,
//! which glibc 2.41 wraps none of: they are made through `syscall(2)`.

use std::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd, RawFd};

use atomos_syscall_process::Errno;

use super::{checked, checked_long, owned_long};

/// `FSOPEN_CLOEXEC` of the kernel's `include/uapi/linux/mount.h`: libc
/// 0.2.180, the version the workspace asks for, has none.
pub(crate) const FSOPEN_CLOEXEC: u32 = 0x0000_0001;

/// `FSMOUNT_CLOEXEC` of `include/uapi/linux/mount.h`, which libc 0.2.180
/// has none of either.
pub(crate) const FSMOUNT_CLOEXEC: u32 = 0x0000_0001;

/// `FSCONFIG_SET_FLAG` of `include/uapi/linux/mount.h`'s
/// `enum fsconfig_command`, which libc 0.2.180 does not declare: a key
/// that takes no value set.
pub(crate) const FSCONFIG_SET_FLAG: u32 = 0;

/// `FSCONFIG_SET_STRING` of the same `enum fsconfig_command`: a key set to
/// a string.
pub(crate) const FSCONFIG_SET_STRING: u32 = 1;

/// `FSCONFIG_CMD_CREATE` of the same `enum fsconfig_command`: the file
/// system made, or found, as the context's options say.
pub(crate) const FSCONFIG_CMD_CREATE: u32 = 6;

/// `mount(2)`: a string not given is a null pointer, which the call takes
/// as "none" for every use here.
pub(crate) fn mount(
    source: Option<&CStr>,
    target: &CStr,
    file_system: Option<&CStr>,
    flags: libc::c_ulong,
    data: Option<&CStr>,
) -> Result<(), Errno> {
    let pointer = |string: Option<&CStr>| string.map_or(std::ptr::null(), CStr::as_ptr);
    // SAFETY: SC-1 for each string given; a null pointer for each that is
    // not, which mount(2) takes as none of it for a bind, a move and a
    // change of propagation, and refuses otherwise.
    checked(unsafe {
        libc::mount(
            pointer(source),
            target.as_ptr(),
            pointer(file_system),
            flags,
            pointer(data).cast(),
        )
    })
    .map(drop)
}

/// `umount2(2)`.
pub(crate) fn umount2(target: &CStr, flags: libc::c_int) -> Result<(), Errno> {
    // SAFETY: SC-1.
    checked(unsafe { libc::umount2(target.as_ptr(), flags) }).map(drop)
}

/// `fsopen(2)`: a context of the file system named, which the options are
/// set on before it is made.
pub(crate) fn fsopen(file_system: &CStr, flags: u32) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-1; the flags are an integer the kernel checks; SC-5 for
    // what it returns.
    owned_long(unsafe { libc::syscall(libc::SYS_fsopen, file_system.as_ptr(), flags) })
}

/// `fsconfig(2)` with an auxiliary of nought: a string not given is a null
/// pointer, which the call takes as none -- the value of a flag, the key
/// and the value of a `FSCONFIG_CMD_*` -- and refuses with `EINVAL` where
/// the command wants one.
pub(crate) fn fsconfig(
    context: BorrowedFd<'_>,
    command: u32,
    key: Option<&CStr>,
    value: Option<&CStr>,
) -> Result<(), Errno> {
    let pointer = |string: Option<&CStr>| string.map_or(std::ptr::null(), CStr::as_ptr);
    // SAFETY: SC-2; SC-1 for each string given, a null pointer for each
    // that is not, which the kernel reads nothing through; the auxiliary
    // is nought, a number, which the commands `mount` asks -- a string, a
    // flag, the file system made -- take as none.
    checked_long(unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            context.as_raw_fd(),
            command,
            pointer(key),
            pointer(value).cast::<libc::c_void>(),
            0_i32,
        )
    })
    .map(drop)
}

/// `fsmount(2)`: the context's file system as a mount of no namespace's
/// tree, a detached one, with the `MOUNT_ATTR_*` of `attributes`.
pub(crate) fn fsmount(
    context: BorrowedFd<'_>,
    flags: u32,
    attributes: u32,
) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-2; the flags and the attributes are integers the kernel
    // checks; SC-5 for what it returns.
    owned_long(unsafe { libc::syscall(libc::SYS_fsmount, context.as_raw_fd(), flags, attributes) })
}

/// `move_mount(2)`: the mount at `from_path` relative to `from` moved to
/// `to_path` relative to `to`, an open descriptor or `AT_FDCWD`, as
/// `fs::Directory` alone makes it.
pub(crate) fn move_mount(
    from: BorrowedFd<'_>,
    from_path: &CStr,
    to: RawFd,
    to_path: &CStr,
    flags: u32,
) -> Result<(), Errno> {
    // SAFETY: SC-2 for `from`, and for `to` as `fs::openat` (open for the
    // borrow `fs::Directory` holds, or `AT_FDCWD`, which names no
    // descriptor); SC-1 for both paths; the flags are an integer the
    // kernel checks.
    checked_long(unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            from.as_raw_fd(),
            from_path.as_ptr(),
            to,
            to_path.as_ptr(),
            flags,
        )
    })
    .map(drop)
}

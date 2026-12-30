// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend (`backend/libc/mount`) by
// Dan Gohman and the rustix contributors, under the MIT licence or the Apache License 2.0
// (ATTRIBUTION.md).

//! Mounting and unmounting.

use std::ffi::CStr;

use atomos_syscall_process::Errno;

use super::checked;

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

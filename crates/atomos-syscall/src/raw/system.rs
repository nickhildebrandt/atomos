// SPDX-License-Identifier: Apache-2.0
//
// `sethostname` follows rustix 1.1.6's libc backend (`backend/libc/system`)
// by Dan Gohman and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md); the rest is atomos's own: `uname` and `sysinfo` written
// here, the others taken from atomos-init's system calls (decision 0125).

//! The machine's own calls: its name, its memory, its kernel's modules, its
//! buffers written out, and its end.

use std::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd};

use atomos_syscall_process::Errno;

use super::{checked, checked_long, zeroed};

/// `sethostname(2)`.
pub(crate) fn sethostname(name: &[u8]) -> Result<(), Errno> {
    // SAFETY: SC-18 -- a slice the call reads and its length; the name
    // needs no NUL.
    checked(unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) }).map(drop)
}

/// `setdomainname(2)`, which the `libc` crate declares for no Linux
/// target: by its number.
pub(crate) fn setdomainname(name: &[u8]) -> Result<(), Errno> {
    // SAFETY: SC-18 -- a slice the call reads and its length; the name
    // needs no NUL.
    checked_long(unsafe { libc::syscall(libc::SYS_setdomainname, name.as_ptr(), name.len()) })
        .map(drop)
}

/// `uname(2)`: the kernel's and the machine's names.
pub(crate) fn uname() -> Result<libc::utsname, Errno> {
    let mut names: libc::utsname = zeroed();
    // SAFETY: SC-4 -- a `struct utsname` the kernel only writes, all zero
    // until then, borrowed mutably for the call and read after it.
    checked(unsafe { libc::uname(&raw mut names) })?;
    Ok(names)
}

/// `sysinfo(2)`: the machine's memory and its load, as the kernel counts
/// them.
pub(crate) fn sysinfo() -> Result<libc::sysinfo, Errno> {
    let mut info: libc::sysinfo = zeroed();
    // SAFETY: SC-4 -- a `struct sysinfo` the kernel only writes, all zero
    // until then, borrowed mutably for the call and read after it.
    checked(unsafe { libc::sysinfo(&raw mut info) })?;
    Ok(info)
}

/// `adjtimex(2)` asked, setting nothing: the kernel's clock state, and the
/// `struct timex` it wrote.
pub(crate) fn adjtimex() -> Result<(libc::c_int, libc::timex), Errno> {
    // `modes` 0, which every field zero is: the call reads and sets nothing.
    let mut clock: libc::timex = zeroed();
    // SAFETY: SC-4 -- a `struct timex` the kernel only writes while `modes`
    // is 0, all zero until then, borrowed mutably for the call and read
    // after it.
    let state = checked(unsafe { libc::adjtimex(&raw mut clock) })?;
    Ok((state, clock))
}

/// `finit_module(2)`, through `syscall(2)`: glibc has no wrapper.
pub(crate) fn finit_module(
    module: BorrowedFd<'_>,
    parameters: &CStr,
    flags: libc::c_int,
) -> Result<(), Errno> {
    // SAFETY: SC-2 for the module's file, SC-1 for its parameters.
    checked_long(unsafe {
        libc::syscall(
            libc::SYS_finit_module,
            module.as_raw_fd(),
            parameters.as_ptr(),
            flags,
        )
    })
    .map(drop)
}

/// `sysconf(_SC_PAGESIZE)`: the size of a page of memory.
pub(crate) fn page_size() -> Result<usize, Errno> {
    // SAFETY: SC-16 -- an integer naming what is asked; the call reads no
    // memory.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).map_err(|_| Errno::INVAL)
}

/// `sync(2)`.
pub(crate) fn sync() {
    // SAFETY: SC-16 -- no argument; it only writes out the kernel's
    // buffers.
    unsafe { libc::sync() };
}

/// `reboot(2)` with a command that ends the machine, or the PID namespace
/// of a process that is its first; returns only where the kernel refused.
pub(crate) fn reboot(command: libc::c_int) -> Errno {
    // SAFETY: SC-16 -- an integer the kernel checks; the commands this
    // crate passes (`RB_AUTOBOOT`, `RB_HALT_SYSTEM`) read no memory.
    unsafe { libc::reboot(command) };
    Errno::last()
}

/// `ioctl(2)` of a device-mapper request on its control device, the request
/// read and answered in place.
///
/// `buffer` holds at least a `struct dm_ioctl`, and the length its header
/// says (`data_size`) is no more than the buffer's: `device_mapper::request`
/// checks both before it calls this.
pub(crate) fn device_mapper(
    control: BorrowedFd<'_>,
    request: libc::Ioctl,
    buffer: &mut [u8],
) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-7 -- the three requests `device_mapper::Command`
    // names are defined with a `struct dm_ioctl` the kernel reads and
    // writes, and no further than its `data_size`, which is checked to lie
    // within the buffer, borrowed mutably for the call.
    checked(unsafe { libc::ioctl(control.as_raw_fd(), request, buffer.as_mut_ptr()) }).map(drop)
}

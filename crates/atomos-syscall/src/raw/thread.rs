// SPDX-License-Identifier: Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend (`backend/libc/thread`) and
// its capability calls by Dan Gohman and the rustix contributors, under the
// Apache License 2.0 (ATTRIBUTION.md).

//! A thread's own calls: its namespaces, capabilities, privileges, name and
//! groups.

use std::ffi::CStr;

use atomos_syscall_process::Errno;

use super::{checked, checked_long};

/// `_LINUX_CAPABILITY_VERSION_3`: two words of each set.
const CAPABILITY_VERSION: u32 = 0x2008_0522;

/// `struct __user_cap_data_struct`, twice: each set's low and high word.
type CapabilityData = [[u32; 3]; 2];

/// `unshare(2)`. The flags never hold `CLONE_FILES` (SC-8):
/// `thread::UnshareFlags` has no constant for it, and `thread::unshare`
/// passes no other bits.
pub(crate) fn unshare(flags: libc::c_int) -> Result<(), Errno> {
    // SAFETY: SC-8 -- an integer, without `CLONE_FILES`; a namespace of its
    // own changes no memory and closes no descriptor of another thread's.
    checked(unsafe { libc::unshare(flags) }).map(drop)
}

/// `capget(2)` of this thread, through `syscall(2)`: glibc has no wrapper.
pub(crate) fn capget() -> Result<CapabilityData, Errno> {
    let mut header = [CAPABILITY_VERSION, 0];
    let mut data: CapabilityData = [[0; 3]; 2];
    // SAFETY: SC-4 -- the kernel's `__user_cap_header_struct` (version,
    // pid 0 for this thread) and two `__user_cap_data_struct`s, which is
    // what version 3 reads and writes, borrowed for the call.
    checked_long(unsafe {
        libc::syscall(libc::SYS_capget, header.as_mut_ptr(), data.as_mut_ptr())
    })?;
    Ok(data)
}

/// `capset(2)` of this thread, through `syscall(2)`.
pub(crate) fn capset(data: &CapabilityData) -> Result<(), Errno> {
    let mut header = [CAPABILITY_VERSION, 0];
    // SAFETY: SC-4 as `capget`; the data is only read.
    checked_long(unsafe { libc::syscall(libc::SYS_capset, header.as_mut_ptr(), data.as_ptr()) })
        .map(drop)
}

/// `gettid(2)`.
pub(crate) fn gettid() -> i32 {
    // SAFETY: SC-16 -- no argument; it cannot fail.
    unsafe { libc::gettid() }
}

/// `prctl(2)` with integer arguments alone: the bounding set, the
/// `no_new_privs` bit, whether the process may be dumped.
pub(crate) fn prctl(option: libc::c_int, argument: libc::c_ulong) -> Result<libc::c_int, Errno> {
    // SAFETY: SC-16 -- the options this crate passes (`PR_CAPBSET_DROP`,
    // `PR_GET_NO_NEW_PRIVS`, `PR_SET_NO_NEW_PRIVS`, `PR_GET_DUMPABLE`,
    // `PR_SET_DUMPABLE`) take integers, and the unused arguments are nought
    // as each requires; none reads or writes memory of ours.
    checked(unsafe { libc::prctl(option, argument, 0_u64, 0_u64, 0_u64) })
}

/// `prctl(PR_SET_NAME)`.
pub(crate) fn set_name(name: &CStr) -> Result<(), Errno> {
    // SAFETY: SC-1 -- the kernel copies at most 15 bytes of it, stopping at
    // its NUL.
    checked(unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr(), 0_u64, 0_u64, 0_u64) }).map(drop)
}

/// `setgroups(2)`.
pub(crate) fn setgroups(groups: &[u32]) -> Result<(), Errno> {
    // SAFETY: SC-18 -- a slice the call reads and its length.
    checked(unsafe { libc::setgroups(groups.len(), groups.as_ptr()) }).map(drop)
}

/// `setresgid(3)`: the real, effective and saved group, all three
/// `group`, every thread's.
pub(crate) fn setresgid(group: u32) -> Result<(), Errno> {
    // SAFETY: SC-16 -- integers alone.
    checked(unsafe { libc::setresgid(group, group, group) }).map(drop)
}

/// `setresuid(3)`: the real, effective and saved user, all three `user`,
/// every thread's.
pub(crate) fn setresuid(user: u32) -> Result<(), Errno> {
    // SAFETY: SC-16 -- integers alone.
    checked(unsafe { libc::setresuid(user, user, user) }).map(drop)
}

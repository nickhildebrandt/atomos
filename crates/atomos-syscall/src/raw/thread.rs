// SPDX-License-Identifier: Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend (`backend/libc/thread`) and
// its capability calls by Dan Gohman and the rustix contributors, under the
// Apache License 2.0 (ATTRIBUTION.md).

//! A thread's own calls: its capabilities, privileges, name and groups.
//! The namespaces it leaves are atomos-syscall-process's (decision 0200).

use std::ffi::CStr;

use atomos_syscall_process::Errno;

use super::{checked, checked_long};

/// `_LINUX_CAPABILITY_VERSION_3`: two words of each set.
const CAPABILITY_VERSION: u32 = 0x2008_0522;

/// `struct __user_cap_data_struct`, twice: each set's low and high word.
type CapabilityData = [[u32; 3]; 2];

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

/// `sched_getcpu(3)`, which the C library answers by `getcpu(2)`'s vDSO.
pub(crate) fn sched_getcpu() -> Result<libc::c_int, Errno> {
    // SAFETY: SC-16 -- no argument.
    checked(unsafe { libc::sched_getcpu() })
}

/// A `prctl(2)` option whose argument is an integer, and only such: the
/// seven this crate asks, each with its argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IntegerOption {
    /// `PR_CAPBSET_DROP`: the capability of this number taken out of the
    /// bounding set.
    DropFromBoundingSet(u32),
    /// `PR_GET_NO_NEW_PRIVS`.
    NoNewPrivileges,
    /// `PR_SET_NO_NEW_PRIVS`, to this value: the kernel takes 1 alone.
    SetNoNewPrivileges(bool),
    /// `PR_GET_DUMPABLE`.
    Dumpable,
    /// `PR_SET_DUMPABLE`, to this value.
    SetDumpable(bool),
    /// `PR_GET_THP_DISABLE`: whether the process's memory is kept off
    /// transparent huge pages.
    HugePagesDisabled,
    /// `PR_SET_THP_DISABLE`, to this value.
    SetHugePagesDisabled(bool),
}

impl IntegerOption {
    /// The option's number and its one argument.
    pub(crate) const fn raw(self) -> (libc::c_int, libc::c_ulong) {
        match self {
            Self::DropFromBoundingSet(capability) => {
                (libc::PR_CAPBSET_DROP, capability as libc::c_ulong)
            }
            Self::NoNewPrivileges => (libc::PR_GET_NO_NEW_PRIVS, 0),
            Self::SetNoNewPrivileges(set) => (libc::PR_SET_NO_NEW_PRIVS, set as libc::c_ulong),
            Self::Dumpable => (libc::PR_GET_DUMPABLE, 0),
            Self::SetDumpable(dumpable) => (libc::PR_SET_DUMPABLE, dumpable as libc::c_ulong),
            Self::HugePagesDisabled => (libc::PR_GET_THP_DISABLE, 0),
            Self::SetHugePagesDisabled(disabled) => {
                (libc::PR_SET_THP_DISABLE, disabled as libc::c_ulong)
            }
        }
    }
}

/// `prctl(2)` of an option whose argument is an integer: what it returns.
pub(crate) fn prctl(option: IntegerOption) -> Result<libc::c_int, Errno> {
    let (option, argument) = option.raw();
    // SAFETY: SC-16 -- each `IntegerOption` takes an integer, and the
    // unused arguments are nought as each requires.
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

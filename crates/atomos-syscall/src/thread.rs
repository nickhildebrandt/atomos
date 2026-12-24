// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `thread` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md); `unshare`
// safe by its flags is atomos's own (decision 0125).

//! The calling thread: its ID, the namespaces it leaves, its capabilities
//! and their bounding set, its `no_new_privs` bit, its name and its groups.

use std::ffi::CStr;

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;
use bitflags::bitflags;

use crate::process::Gid;
use crate::raw;
use crate::raw::thread::IntegerOption;

bitflags! {
    /// `CLONE_NEW*`: the namespaces [`unshare`] gives the thread its own of.
    ///
    /// It has no constant for `CLONE_FILES`, and [`unshare`] passes only
    /// these: unsharing the descriptor table is the one thing `unshare`
    /// does that can leave another thread holding a descriptor that is no
    /// longer this one's -- rustix made its `unshare` unsafe for it -- and
    /// atomos never asks it, so the call is safe by what it can be told.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct UnshareFlags: u32 {
        /// `CLONE_NEWUSER`: a user namespace.
        const NEWUSER = libc::CLONE_NEWUSER as u32;
        /// `CLONE_NEWNS`: a mount namespace.
        const NEWNS = libc::CLONE_NEWNS as u32;
        /// `CLONE_NEWUTS`: a host name of its own.
        const NEWUTS = libc::CLONE_NEWUTS as u32;
        /// `CLONE_NEWPID`: a PID namespace, for its children.
        const NEWPID = libc::CLONE_NEWPID as u32;
        /// `CLONE_NEWIPC`: System V IPC and POSIX message queues of its own.
        const NEWIPC = libc::CLONE_NEWIPC as u32;
        /// `CLONE_NEWNET`: a network of its own.
        const NEWNET = libc::CLONE_NEWNET as u32;
    }
}

bitflags! {
    /// A set of capabilities, capabilities(7): bit `n` is capability `n`,
    /// numbered as `<linux/capability.h>` numbers them -- the C library
    /// declares none.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct CapabilitySet: u64 {
        /// `CAP_SETPCAP`: among others, the right to take a capability out
        /// of the bounding set.
        const SETPCAP = 1 << 8;
        /// `CAP_NET_ADMIN`.
        const NET_ADMIN = 1 << 12;
        /// `CAP_NET_RAW`.
        const NET_RAW = 1 << 13;
        /// `CAP_SYS_MODULE`.
        const SYS_MODULE = 1 << 16;
        /// `CAP_SYS_RAWIO`.
        const SYS_RAWIO = 1 << 17;
        /// `CAP_SYS_ADMIN`.
        const SYS_ADMIN = 1 << 21;
        /// `CAP_SYS_BOOT`.
        const SYS_BOOT = 1 << 22;
        /// `CAP_SYS_RESOURCE`.
        const SYS_RESOURCE = 1 << 24;
        /// `CAP_SYS_TIME`.
        const SYS_TIME = 1 << 25;
        /// `CAP_MAC_OVERRIDE`.
        const MAC_OVERRIDE = 1 << 32;
        /// `CAP_MAC_ADMIN`.
        const MAC_ADMIN = 1 << 33;
        /// `CAP_PERFMON`.
        const PERFMON = 1 << 38;
        /// `CAP_BPF`.
        const BPF = 1 << 39;

        // A set the kernel hands back keeps every capability it holds.
        const _ = !0;
    }
}

/// A thread's three sets of capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CapabilitySets {
    /// What the kernel checks it for.
    pub effective: CapabilitySet,
    /// What it may make effective.
    pub permitted: CapabilitySet,
    /// What a program it executes may keep.
    pub inheritable: CapabilitySet,
}

/// `unshare(2)`: the thread given namespaces of its own. A user namespace
/// is refused to a process with more than one thread.
///
/// # Errors
///
/// [`Errno::INVAL`] for flags this crate does not name -- bits retained by
/// `from_bits_retain`, `CLONE_FILES` among them (SC-8) -- before the
/// kernel is asked; what the kernel answered: [`Errno::INVAL`] for a user
/// namespace asked with threads, [`Errno::PERM`] without the right to.
pub fn unshare(flags: UnshareFlags) -> Result<(), Errno> {
    if !flags.difference(UnshareFlags::all()).is_empty() {
        return Err(Errno::INVAL);
    }
    raw::thread::unshare(flags.bits().cast_signed())
}

/// `capget(2)`: the thread's capabilities.
///
/// # Errors
///
/// What the kernel answered.
pub fn capabilities() -> Result<CapabilitySets, Errno> {
    let [low, high] = raw::thread::capget()?;
    let set = |index: usize| {
        CapabilitySet::from_bits_retain(u64::from(low[index]) | u64::from(high[index]) << 32)
    };
    Ok(CapabilitySets {
        effective: set(0),
        permitted: set(1),
        inheritable: set(2),
    })
}

/// `capset(2)`: the thread's capabilities set; one is only ever taken out
/// of the permitted set, never put back.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] for a capability added that
/// it does not hold.
pub fn set_capabilities(sets: CapabilitySets) -> Result<(), Errno> {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a 64-bit set split into its two 32-bit words, the low one taken by truncation"
    )]
    let words = |set: CapabilitySet| {
        let bits = set.bits();
        [bits as u32, (bits >> 32) as u32]
    };
    let [effective, permitted, inheritable] =
        [sets.effective, sets.permitted, sets.inheritable].map(words);
    raw::thread::capset(&[
        [effective[0], permitted[0], inheritable[0]],
        [effective[1], permitted[1], inheritable[1]],
    ])
}

/// `prctl(PR_CAPBSET_DROP)`: one capability taken out of the bounding set,
/// so that no program this process executes regains it.
///
/// # Errors
///
/// [`Errno::INVAL`] for a set that is not one capability; what the kernel
/// answered: [`Errno::PERM`] without `CAP_SETPCAP`.
pub fn remove_capability_from_bounding_set(capability: CapabilitySet) -> Result<(), Errno> {
    if capability.bits().count_ones() != 1 {
        return Err(Errno::INVAL);
    }
    raw::thread::prctl(IntegerOption::DropFromBoundingSet(
        capability.bits().trailing_zeros(),
    ))
    .map(drop)
}

/// `gettid(2)`: the calling thread's ID, the process's for its first
/// thread.
///
/// # Errors
///
/// [`Errno::INVAL`] for an ID no thread has, which the kernel never
/// answers and no `Pid` holds.
pub fn gettid() -> Result<Pid, Errno> {
    Pid::from_raw(raw::thread::gettid()).ok_or(Errno::INVAL)
}

/// `prctl(PR_GET_NO_NEW_PRIVS)`: whether the thread may gain no privileges
/// by executing a program.
///
/// # Errors
///
/// What the kernel answered.
pub fn no_new_privs() -> Result<bool, Errno> {
    raw::thread::prctl(IntegerOption::NoNewPrivileges).map(|set| set == 1)
}

/// `prctl(PR_SET_NO_NEW_PRIVS)`: no privilege gained by executing a program
/// from now on -- once set, never cleared.
///
/// # Errors
///
/// [`Errno::INVAL`] for clearing it, as the kernel answers it.
pub fn set_no_new_privs(set: bool) -> Result<(), Errno> {
    raw::thread::prctl(IntegerOption::SetNoNewPrivileges(set)).map(drop)
}

/// `prctl(PR_SET_NAME)`: the thread's name, cut to 15 bytes.
///
/// # Errors
///
/// What the kernel answered.
pub fn set_name(name: &CStr) -> Result<(), Errno> {
    raw::thread::set_name(name)
}

/// `setgroups(3)`: the process's supplementary groups -- every thread's,
/// as the C library sets them, not the calling thread's alone, as the
/// system call would: a sandbox that leaves its groups leaves them whole.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `CAP_SETGID`, or in a
/// user namespace whose `setgroups` is denied.
pub fn setgroups(groups: &[Gid]) -> Result<(), Errno> {
    let groups: Vec<u32> = groups.iter().map(|group| group.as_raw()).collect();
    raw::thread::setgroups(&groups)
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{CapabilitySet, UnshareFlags};

    #[test]
    fn a_user_namespace_is_refused_to_a_process_with_threads() {
        // This test's own process has the harness's threads.
        assert_eq!(super::unshare(UnshareFlags::NEWUSER), Err(Errno::INVAL));
    }

    /// Technique: partition (each of the five options); oracle: prctl(2)
    /// and the kernel's `include/uapi/linux/prctl.h` through linux-raw-sys --
    /// each option's number, and the one integer argument it takes.
    #[test]
    fn each_option_of_prctl_is_the_kernel_s_with_its_one_argument() {
        use linux_raw_sys::prctl as kernel;

        use crate::raw::thread::IntegerOption;

        let number = |option: IntegerOption| option.raw().0.cast_unsigned();
        for (option, theirs, argument) in [
            (
                IntegerOption::DropFromBoundingSet(21),
                kernel::PR_CAPBSET_DROP,
                21,
            ),
            (
                IntegerOption::NoNewPrivileges,
                kernel::PR_GET_NO_NEW_PRIVS,
                0,
            ),
            (
                IntegerOption::SetNoNewPrivileges(true),
                kernel::PR_SET_NO_NEW_PRIVS,
                1,
            ),
            (
                IntegerOption::SetNoNewPrivileges(false),
                kernel::PR_SET_NO_NEW_PRIVS,
                0,
            ),
            (IntegerOption::Dumpable, kernel::PR_GET_DUMPABLE, 0),
            (IntegerOption::SetDumpable(true), kernel::PR_SET_DUMPABLE, 1),
            (
                IntegerOption::SetDumpable(false),
                kernel::PR_SET_DUMPABLE,
                0,
            ),
        ] {
            assert_eq!(number(option), theirs, "{option:?}");
            assert_eq!(option.raw().1, argument, "{option:?}");
        }
    }

    #[test]
    fn the_flags_are_the_kernel_s() {
        use linux_raw_sys::general as kernel;
        for (ours, theirs) in [
            (UnshareFlags::NEWUSER.bits(), kernel::CLONE_NEWUSER),
            (UnshareFlags::NEWNS.bits(), kernel::CLONE_NEWNS),
            (UnshareFlags::NEWUTS.bits(), kernel::CLONE_NEWUTS),
            (UnshareFlags::NEWPID.bits(), kernel::CLONE_NEWPID),
            (UnshareFlags::NEWIPC.bits(), kernel::CLONE_NEWIPC),
            (UnshareFlags::NEWNET.bits(), kernel::CLONE_NEWNET),
        ] {
            assert_eq!(ours, theirs);
        }
        assert_eq!(UnshareFlags::all().bits() & kernel::CLONE_FILES, 0);
        for (ours, theirs) in [
            (
                CapabilitySet::NET_ADMIN,
                linux_raw_sys::general::CAP_NET_ADMIN,
            ),
            (CapabilitySet::NET_RAW, kernel::CAP_NET_RAW),
            (CapabilitySet::SYS_MODULE, kernel::CAP_SYS_MODULE),
            (CapabilitySet::SYS_RAWIO, kernel::CAP_SYS_RAWIO),
            (CapabilitySet::SYS_ADMIN, kernel::CAP_SYS_ADMIN),
            (CapabilitySet::SYS_BOOT, kernel::CAP_SYS_BOOT),
            (CapabilitySet::SYS_RESOURCE, kernel::CAP_SYS_RESOURCE),
            (CapabilitySet::SYS_TIME, kernel::CAP_SYS_TIME),
            (CapabilitySet::MAC_OVERRIDE, kernel::CAP_MAC_OVERRIDE),
            (CapabilitySet::MAC_ADMIN, kernel::CAP_MAC_ADMIN),
            (CapabilitySet::PERFMON, kernel::CAP_PERFMON),
            (CapabilitySet::BPF, kernel::CAP_BPF),
        ] {
            assert_eq!(ours.bits(), 1 << theirs);
        }
    }
}

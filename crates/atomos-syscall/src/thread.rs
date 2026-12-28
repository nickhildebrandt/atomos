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

use crate::process::{Gid, Uid};
use crate::raw;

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
    raw::thread::prctl(
        libc::PR_CAPBSET_DROP,
        u64::from(capability.bits().trailing_zeros()),
    )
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
    raw::thread::prctl(libc::PR_GET_NO_NEW_PRIVS, 0).map(|set| set == 1)
}

/// `prctl(PR_SET_NO_NEW_PRIVS)`: no privilege gained by executing a program
/// from now on -- once set, never cleared.
///
/// # Errors
///
/// [`Errno::INVAL`] for clearing it, as the kernel answers it.
pub fn set_no_new_privs(set: bool) -> Result<(), Errno> {
    raw::thread::prctl(libc::PR_SET_NO_NEW_PRIVS, u64::from(set)).map(drop)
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

/// `setresgid(3)`, then `setresuid(3)`: the process's real, effective and
/// saved group all `group`, and its user all `user` -- every thread's, as
/// the C library sets them, not the calling thread's alone, as the system
/// calls would. The group first: once the user is no longer root, nothing
/// is left that may change it. A process that was root and holds no root's
/// ID after the change loses every capability with it (capabilities(7),
/// "Effect of user ID changes on capabilities").
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `CAP_SETGID` or
/// `CAP_SETUID` for an ID the process does not already hold; then the user
/// is as it was, and the group may have changed.
pub fn set_identity(user: Uid, group: Gid) -> Result<(), Errno> {
    raw::thread::setresgid(group.as_raw())?;
    raw::thread::setresuid(user.as_raw())
}

/// A test's namespaces: this process, which must have no other thread --
/// a child [`crate::raw::process::forked`] made -- given a user namespace
/// in which it is root, mapped to its user and group, and a mount namespace
/// of its own; whether it was.
#[cfg(test)]
pub(crate) fn in_namespaces() -> bool {
    let (user, group) = (
        crate::process::geteuid().as_raw(),
        crate::process::getegid().as_raw(),
    );
    unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNS).is_ok()
        && std::fs::write("/proc/self/setgroups", b"deny").is_ok()
        && std::fs::write("/proc/self/uid_map", format!("0 {user} 1")).is_ok()
        && std::fs::write("/proc/self/gid_map", format!("0 {group} 1")).is_ok()
}

/// A test's process without a capability left: every set emptied; whether
/// it was.
#[cfg(test)]
pub(crate) fn without_capabilities() -> bool {
    let none = CapabilitySet::empty();
    set_capabilities(CapabilitySets {
        effective: none,
        permitted: none,
        inheritable: none,
    })
    .is_ok()
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{CapabilitySet, CapabilitySets, UnshareFlags};
    use crate::process::{Gid, Uid};
    use crate::raw::process::forked;

    #[test]
    fn a_user_namespace_makes_the_thread_root_with_every_capability_in_it() {
        let status = forked(|| {
            super::in_namespaces()
                && crate::process::geteuid().is_root()
                && super::capabilities().is_ok_and(|held| {
                    held.effective
                        .contains(CapabilitySet::SYS_ADMIN | CapabilitySet::NET_ADMIN)
                        && held.permitted == held.effective
                })
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_user_namespace_is_refused_to_a_process_with_threads() {
        // This test's own process has the harness's threads.
        assert_eq!(super::unshare(UnshareFlags::NEWUSER), Err(Errno::INVAL));
    }

    #[test]
    fn capabilities_are_taken_out_and_never_put_back() {
        let status = forked(|| {
            let taken = CapabilitySet::SYS_ADMIN | CapabilitySet::BPF;
            super::in_namespaces()
                && super::capabilities().is_ok_and(|held| {
                    super::set_capabilities(CapabilitySets {
                        effective: held.effective - taken,
                        permitted: held.permitted - taken,
                        inheritable: held.inheritable,
                    })
                    .is_ok()
                        && super::capabilities().is_ok_and(|now| {
                            !now.effective.intersects(taken) && !now.permitted.intersects(taken)
                        })
                        // Put back, it is refused: it is no longer permitted.
                        && super::set_capabilities(held) == Err(Errno::PERM)
                })
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn the_bounding_set_loses_one_capability_at_a_time() {
        let status = forked(|| {
            super::in_namespaces()
                && super::remove_capability_from_bounding_set(CapabilitySet::SYS_MODULE).is_ok()
                && std::fs::read_to_string("/proc/self/status").is_ok_and(|status| {
                    status.lines().any(|line| {
                        line.strip_prefix("CapBnd:").is_some_and(|bits| {
                            u64::from_str_radix(bits.trim(), 16)
                                .is_ok_and(|bits| bits & CapabilitySet::SYS_MODULE.bits() == 0)
                        })
                    })
                })
                && super::remove_capability_from_bounding_set(
                    CapabilitySet::SYS_ADMIN | CapabilitySet::BPF,
                ) == Err(Errno::INVAL)
                && super::remove_capability_from_bounding_set(CapabilitySet::empty())
                    == Err(Errno::INVAL)
                && super::without_capabilities()
                && super::remove_capability_from_bounding_set(CapabilitySet::SYS_TIME)
                    == Err(Errno::PERM)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn no_new_privileges_once_set_stays_set() {
        let status = forked(|| {
            super::no_new_privs() == Ok(false)
                && super::set_no_new_privs(true).is_ok()
                && super::no_new_privs() == Ok(true)
                && super::set_no_new_privs(false) == Err(Errno::INVAL)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_thread_s_name_is_what_proc_shows() {
        let status = forked(|| {
            super::set_name(c"atomos-syscall-named").is_ok()
                && std::fs::read_to_string("/proc/thread-self/comm")
                    .is_ok_and(|name| name == "atomos-syscall-\n")
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn the_groups_are_left_only_with_the_right_to() {
        // Root on the machine may leave its groups; anybody else, and root
        // of a user namespace whose `setgroups` is denied, may not.
        let root = crate::process::geteuid().is_root();
        let expected = if root { Ok(()) } else { Err(Errno::PERM) };
        let status = forked(|| super::setgroups(&[]) == expected);
        assert_eq!(status, 0);
        let status = forked(|| {
            super::in_namespaces()
                && super::setgroups(&[crate::process::getegid()]) == Err(Errno::PERM)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn an_identity_is_taken_only_where_it_may_be() {
        // Requirement (crashsecrets): a root process gives its user and
        // group up for an account's, process-wide. Technique: a child takes
        // its own IDs again, which needs no right, and, root of a user
        // namespace that maps its one ID, an ID the namespace does not map.
        // Oracle: getuid and getgid after, and the kernel's answer.
        let status = forked(|| {
            let (user, group) = (crate::process::getuid(), crate::process::getgid());
            let taken = Uid::of_account(user.as_raw());
            super::set_identity(taken, Gid::of_account(group.as_raw())).is_ok()
                && crate::process::getuid() == user
                && crate::process::geteuid() == user
                && crate::process::getgid() == group
        });
        assert_eq!(status, 0);
        let status = forked(|| {
            super::in_namespaces()
                && super::set_identity(Uid::of_account(1), Gid::of_account(1)) == Err(Errno::INVAL)
                && crate::process::getuid().is_root()
        });
        assert_eq!(status, 0);
    }

    /// `CLONE_FILES`, retained into the flags past their constants, is refused
    /// before `unshare` is made, alone or beside a flag it names.
    ///
    /// Verifies: SC-8
    #[test]
    fn a_flag_this_crate_does_not_name_never_reaches_the_kernel() {
        // CLONE_FILES, retained into the flags past their constants: the
        // descriptor table it would unshare is the one SC-8 keeps whole.
        // Asked of a child, so that nothing of the test's own changes were
        // it to reach the kernel, which grants it without privilege.
        let files = UnshareFlags::from_bits_retain(libc::CLONE_FILES.cast_unsigned());
        let status = forked(|| super::unshare(files) == Err(Errno::INVAL));
        assert_eq!(status, 0);
        let mixed = UnshareFlags::NEWUTS | files;
        let status = forked(|| super::unshare(mixed) == Err(Errno::INVAL));
        assert_eq!(status, 0);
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

    #[test]
    fn a_thread_s_id_is_its_own_and_the_first_s_the_process_s() {
        let main = super::gettid().expect("its ID");
        let other = std::thread::spawn(|| super::gettid().expect("its ID"))
            .join()
            .expect("the thread ended");
        assert_ne!(main, other);
        let status = forked(|| super::gettid() == crate::process::getpid());
        assert_eq!(status, 0);
    }
}

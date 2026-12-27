// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `thread` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! The calling thread: its ID, the namespaces it leaves, its capabilities
//! and their bounding set, its `no_new_privs` bit, its name and its groups.
//! `unshare` and its flags are atomos-syscall-process's, beneath this crate,
//! which the CI's driver calls too (decision 0200).

use std::ffi::CStr;

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;
use bitflags::bitflags;

use crate::process::Gid;
use crate::raw;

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

/// Every capability the thread holds given up: taken out of the bounding
/// set where the thread holds `CAP_SETPCAP`, so that no program it executes
/// regains one, and its three sets emptied, the ambient set with them --
/// the one way atomos gives a thread's capabilities up (CONTRIBUTING §5d
/// rule 28). A thread that holds none is left alone, with no `capset(2)`,
/// which a unit that refuses `@privileged` ends it for: its ambient set is
/// empty too where nothing is permitted or inheritable, and the bounding set
/// is touched only with `CAP_SETPCAP`.
///
/// # Errors
///
/// What the kernel answered.
pub fn give_up_capabilities() -> Result<(), Errno> {
    let held = capabilities()?;
    let none = CapabilitySet::empty();
    if held.effective == none && held.permitted == none && held.inheritable == none {
        return Ok(());
    }
    if held.effective.contains(CapabilitySet::SETPCAP) {
        (0..u64::BITS).try_for_each(out_of_bounds)?;
    }
    set_capabilities(CapabilitySets {
        effective: none,
        permitted: none,
        inheritable: none,
    })
}

/// Capability number `bit` taken out of the bounding set: past the last
/// capability the kernel knows (`EINVAL`), there is none to take out.
fn out_of_bounds(bit: u32) -> Result<(), Errno> {
    match remove_capability_from_bounding_set(CapabilitySet::from_bits_retain(1 << bit)) {
        Err(Errno::INVAL) => Ok(()),
        dropped => dropped,
    }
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

/// `sched_getcpu(3)`: the processor the calling thread runs on, as it
/// asks -- the scheduler may move it the moment after.
///
/// # Errors
///
/// What the kernel answered.
pub fn processor() -> Result<u32, Errno> {
    raw::thread::sched_getcpu().and_then(|cpu| u32::try_from(cpu).map_err(|_| Errno::INVAL))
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
    atomos_syscall_process::thread::unshare(
        atomos_syscall_process::thread::UnshareFlags::NEWUSER
            | atomos_syscall_process::thread::UnshareFlags::NEWNS,
    )
    .is_ok()
        && std::fs::write("/proc/self/setgroups", b"deny").is_ok()
        && std::fs::write("/proc/self/uid_map", format!("0 {user} 1")).is_ok()
        && std::fs::write("/proc/self/gid_map", format!("0 {group} 1")).is_ok()
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{CapabilitySet, CapabilitySets};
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
                && bounding().is_some_and(|bits| !bits.contains(CapabilitySet::SYS_MODULE))
                && super::remove_capability_from_bounding_set(
                    CapabilitySet::SYS_ADMIN | CapabilitySet::BPF,
                ) == Err(Errno::INVAL)
                && super::remove_capability_from_bounding_set(CapabilitySet::empty())
                    == Err(Errno::INVAL)
                && super::give_up_capabilities().is_ok()
                && super::remove_capability_from_bounding_set(CapabilitySet::SYS_TIME)
                    == Err(Errno::PERM)
        });
        assert_eq!(status, 0);
    }

    /// The thread's bounding set, as `/proc/self/status` says it
    /// (its `CapBnd` line, proc(5)); none where it says none.
    fn bounding() -> Option<CapabilitySet> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let bits = status
            .lines()
            .find_map(|line| line.strip_prefix("CapBnd:"))?;
        u64::from_str_radix(bits.trim(), 16)
            .ok()
            .map(CapabilitySet::from_bits_retain)
    }

    /// Whether the loopback of the thread's network namespace was brought
    /// up, which takes `CAP_NET_ADMIN` there (rtnetlink(7)): in a namespace
    /// of its own, the loopback is the first card.
    fn loopback_brought_up() -> bool {
        use crate::net::netlink::tests::wire;
        let up = libc::IFF_UP.cast_unsigned();
        wire::new_link(0, &wire::link_message(1, up, up))
    }

    /// Every capability given up, by a thread that holds them all in a user
    /// namespace of its own: its three sets and its bounding set empty, and
    /// a call that takes `CAP_NET_ADMIN`, made before, refused after
    /// (capabilities(7)).
    #[test]
    fn capabilities_given_up_leave_every_set_and_the_bounding_set_empty() {
        let status = forked(|| {
            super::in_namespaces()
                && atomos_syscall_process::thread::unshare(
                    atomos_syscall_process::thread::UnshareFlags::NEWNET,
                )
                .is_ok()
                && loopback_brought_up()
                && super::give_up_capabilities().is_ok()
                && super::capabilities().is_ok_and(|now| {
                    now.effective.is_empty()
                        && now.permitted.is_empty()
                        && now.inheritable.is_empty()
                })
                && bounding().is_some_and(|bits| bits.is_empty())
                && !loopback_brought_up()
        });
        assert_eq!(status, 0);
    }

    /// Given up by a thread without `CAP_SETPCAP`, every set is emptied
    /// and the bounding set, which only that capability changes, is left
    /// as it was.
    #[test]
    fn capabilities_given_up_without_setpcap_leave_the_bounding_set() {
        let status = forked(|| {
            super::in_namespaces()
                && super::capabilities().is_ok_and(|held| {
                    let before = bounding();
                    super::set_capabilities(CapabilitySets {
                        effective: held.effective - CapabilitySet::SETPCAP,
                        ..held
                    })
                    .is_ok()
                        && super::give_up_capabilities().is_ok()
                        && super::capabilities()
                            .is_ok_and(|now| now.effective.is_empty() && now.permitted.is_empty())
                        && before.is_some_and(|bits| bits.contains(CapabilitySet::SYS_ADMIN))
                        && bounding() == before
                })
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
    fn the_flags_are_the_kernel_s() {
        use linux_raw_sys::general as kernel;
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

    /// Verifies: SC-16. Technique: partition -- the processor the calling
    /// thread runs on. Oracle: specification -- the kernel's list of the
    /// processors online, which the one a thread runs on is among.
    #[test]
    fn a_thread_runs_on_a_processor_online() {
        let cpu = super::processor().expect("its processor");
        let online = std::fs::read_to_string("/sys/devices/system/cpu/online").expect("online");
        let among = online.trim().split(',').any(|range| {
            let (first, last) = range.split_once('-').unwrap_or((range, range));
            (first.parse().expect("a number")..=last.parse().expect("a number")).contains(&cpu)
        });
        assert!(among, "{cpu} of {online}");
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

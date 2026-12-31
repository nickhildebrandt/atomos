// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/thread/id.rs`, `src/thread/libcap.rs`,
//! `src/thread/prctl.rs`, `src/thread/sched.rs`; changed by atomos as the
//! crate's `ATTRIBUTION.md` says file by file.
//!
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
use crate::raw::thread::IntegerOption;

bitflags! {
    /// A set of capabilities, capabilities(7): bit `n` is capability `n`,
    /// numbered as `<linux/capability.h>` numbers them -- the C library
    /// declares none.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct CapabilitySet: u64 {
        /// `CAP_SETPCAP`: among others, the right to take a capability out
        /// of the bounding set.
        const SETPCAP = 1 << 8;
        /// `CAP_LINUX_IMMUTABLE`: the right to set or clear a file's
        /// immutable and append-only flags.
        const LINUX_IMMUTABLE = 1 << 9;
        /// `CAP_NET_ADMIN`.
        const NET_ADMIN = 1 << 12;
        /// `CAP_NET_RAW`.
        const NET_RAW = 1 << 13;
        /// `CAP_SYS_MODULE`.
        const SYS_MODULE = 1 << 16;
        /// `CAP_SYS_RAWIO`.
        const SYS_RAWIO = 1 << 17;
        /// `CAP_SYS_PTRACE`.
        const SYS_PTRACE = 1 << 19;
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
        /// `CAP_WAKE_ALARM`: the right to make a timer that wakes the
        /// machine from suspend (`CLOCK_BOOTTIME_ALARM`).
        const WAKE_ALARM = 1 << 35;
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

/// `capset(2)`: the thread's effective set made `effective`, its permitted
/// and inheritable sets left as they are -- the one way atomos raises a
/// capability for the steps that need it and lowers it again, so that a
/// program holding one permitted reads what others send it with none
/// effective (decision 0139 as amended, D-20261227-1526-6). A thread whose
/// effective set already is `effective` is left alone, with no
/// `capset(2)`.
///
/// # Errors
///
/// [`Errno::PERM`] for a capability asked that the permitted set does not
/// hold, before the kernel is asked, as capset(2) itself would answer;
/// otherwise what the kernel answered.
#[expect(
    clippy::disallowed_methods,
    reason = "the effective set changed by the call itself, its own crate: atomos_syscall::thread::set_capabilities, the one way a thread's three capability sets are set (ci/owners.tsv, D-20261231-0912)"
)]
pub fn set_effective_capabilities(effective: CapabilitySet) -> Result<(), Errno> {
    let held = capabilities()?;
    if !held.permitted.contains(effective) {
        return Err(Errno::PERM);
    }
    if held.effective == effective {
        return Ok(());
    }
    self::set_capabilities(CapabilitySets { effective, ..held })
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
#[expect(
    clippy::disallowed_methods,
    reason = "every set emptied by the call itself, its own crate: atomos_syscall::thread::set_capabilities, the one way a thread's three capability sets are set (ci/owners.tsv, D-20261231-0912)"
)]
pub fn give_up_capabilities() -> Result<(), Errno> {
    let held = capabilities()?;
    let none = CapabilitySet::empty();
    if held.effective == none && held.permitted == none && held.inheritable == none {
        return Ok(());
    }
    if held.effective.contains(CapabilitySet::SETPCAP) {
        (0..u64::BITS).try_for_each(out_of_bounds)?;
    }
    self::set_capabilities(CapabilitySets {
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
    use super::CapabilitySet;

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
            (
                CapabilitySet::NET_ADMIN,
                linux_raw_sys::general::CAP_NET_ADMIN,
            ),
            (CapabilitySet::NET_RAW, kernel::CAP_NET_RAW),
            (CapabilitySet::SYS_MODULE, kernel::CAP_SYS_MODULE),
            (CapabilitySet::SYS_RAWIO, kernel::CAP_SYS_RAWIO),
            (CapabilitySet::SYS_PTRACE, kernel::CAP_SYS_PTRACE),
            (CapabilitySet::SYS_ADMIN, kernel::CAP_SYS_ADMIN),
            (CapabilitySet::SYS_BOOT, kernel::CAP_SYS_BOOT),
            (CapabilitySet::SYS_RESOURCE, kernel::CAP_SYS_RESOURCE),
            (CapabilitySet::SYS_TIME, kernel::CAP_SYS_TIME),
            (CapabilitySet::MAC_OVERRIDE, kernel::CAP_MAC_OVERRIDE),
            (CapabilitySet::MAC_ADMIN, kernel::CAP_MAC_ADMIN),
            (CapabilitySet::WAKE_ALARM, kernel::CAP_WAKE_ALARM),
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
}

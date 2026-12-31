// SPDX-License-Identifier: Apache-2.0

//! An instance confined for its one caller, before it reads a byte of the
//! call: by atomos-confinement's layers (decision 0139, as amended
//! 2026-12-24 for a call restricted by its arguments), never by a filter of
//! its own.
//!
//! 1. one thread ([`layers::single_threaded`]): a filter confines the
//!    thread that lays it;
//! 2. its limits ([`LIMITS`]): its memory, no file grown, a handful of
//!    descriptors and seconds of the processor;
//! 3. `no_new_privs`, and the process undumpable
//!    ([`layers::forbid_privileges`]) -- a credential change makes it so as
//!    well;
//! 4. last, its list of system calls ([`allow_list`]), with `setresuid`
//!    and `setresgid` restricted to this caller's ids: `setresuid(-1,
//!    <the caller's user>, -1)` and `setresgid(-1, <the caller's group>,
//!    -1)` alone. Every other id-changing call -- `setuid`, `setreuid`,
//!    `setfsuid`, `setfsgid`, `setgroups` and the group's kin -- is on no
//!    list, nor are `capset`, `prctl`, `execve`, `socket` and `connect`:
//!    each ends the instance. So an instance an attacker took over can take
//!    no id but its caller's -- never root's, never another person's --,
//!    make no socket and run no program.
//!
//! No Landlock domain: a process in one may trace -- and so see under a
//! `/proc` mounted `hidepid=invisible`, and open the namespace of -- only a
//! process in its own domain or one beneath it (the kernel's
//! `Documentation/userspace-api/landlock.rst`, "Ptrace restrictions"), and
//! the caller's process is in none, so an instance in a domain sees no
//! process at all. What it opens is held by its unit's walls
//! (`ProtectSystem=strict`, its records read-only) and its `AppArmor`
//! profile, which grants it `/proc` and its records alone.
//!
//! What a map says, the filter cannot read: that judgement is
//! [`crate::judgement`]'s. An instance taken over still holds both
//! capabilities and may write a map of any ids into a namespace its caller
//! owns -- which is root's power over that namespace's files on the
//! machine --, so the confinement bounds where a taken instance reaches,
//! never what a map it writes says.

use atomos_confinement::layers::{self, Limits};
use atomos_confinement::system_calls::{AllowList, Condition, Restriction};
use atomos_syscall::seccomp::{Argument, SystemCall};

use crate::judgement::Caller;

/// The list's file: each call with why it is there.
pub const SYSTEM_CALLS: &str = include_str!("../data/system-calls");

/// What `-1` is as a filter reads it: the id `setresuid(2)` leaves as it
/// is, passed zero-extended (`atomos_syscall::process::setresuid`).
const UNCHANGED: u64 = 0xFFFF_FFFF;

/// An instance's limits: memory for a call of at most
/// [`atomos_idmap_interface::LIMIT`] and its parse, no file grown -- it
/// writes into files the kernel sizes --, the descriptors it holds at once
/// (its three streams, the connection, the pidfd, the process's
/// directory, a namespace and its parent, a file) with room, and seconds
/// of the processor no answer comes near.
pub const LIMITS: Limits = Limits {
    address_space: 256 << 20,
    file_size: 0,
    descriptors: 32,
    processor_seconds: 5,
};

/// `call` restricted to `conditions`, each an argument and the one value
/// it may have; none where Linux 6.12 has no such call.
fn restricted(call: &str, conditions: &[(Argument, &[u64])]) -> Option<Restriction> {
    Some(Restriction {
        call: call.parse::<SystemCall>().ok()?,
        conditions: conditions
            .iter()
            .map(|(argument, values)| Condition {
                argument: *argument,
                values: values.iter().copied().collect(),
            })
            .collect(),
    })
}

/// The instance's list for `caller`: [`SYSTEM_CALLS`] read, `setresuid`
/// and `setresgid` restricted to the caller's effective ids alone,
/// `ioctl` to the two requests of a user namespace's descriptor, and
/// `fcntl` to `F_GETFD`. A list not made holds why, and the instance ends
/// with it ([`AllowList::made`]).
#[must_use]
pub fn allow_list(caller: Caller) -> AllowList {
    let user = u64::from(caller.uid());
    let group = u64::from(caller.gid());
    AllowList::made(
        SYSTEM_CALLS,
        [
            restricted(
                "setresuid",
                &[
                    (Argument::First, &[UNCHANGED]),
                    (Argument::Second, &[user]),
                    (Argument::Third, &[UNCHANGED]),
                ],
            ),
            restricted(
                "setresgid",
                &[
                    (Argument::First, &[UNCHANGED]),
                    (Argument::Second, &[group]),
                    (Argument::Third, &[UNCHANGED]),
                ],
            ),
            restricted(
                "ioctl",
                &[(Argument::Second, &atomos_syscall::namespace::REQUESTS)],
            ),
            Restriction::descriptor_flags_read(),
        ],
    )
}

/// The instance confined for `caller`, every layer in its order.
///
/// # Errors
///
/// The first layer that could not be laid: the instance does not go on
/// to the call.
pub fn confine(caller: Caller) -> Result<(), layers::Error> {
    layers::single_threaded()?;
    layers::limit_resources(&LIMITS)?;
    layers::forbid_privileges()?;
    layers::restrict_system_calls(&allow_list(caller))
}

#[cfg(test)]
mod tests {
    use atomos_syscall::seccomp::{Argument, SystemCall};

    use super::{UNCHANGED, allow_list};
    use crate::judgement::Caller;

    /// `call`, by its name.
    fn call(name: &str) -> SystemCall {
        name.parse().expect("a call Linux 6.12 has")
    }

    /// Verifies: REQ-ENV-40. Technique: partition. Oracle: specification.
    ///
    /// An instance takes no id but its caller's, and makes no other call
    /// that changes an id, a capability, a program or a socket (decision
    /// 0325's amendment, point 7): the list as data -- each restricted
    /// call's conditions, and each refused call absent -- held to
    /// setresuid(2), where `-1` leaves an id as it is, and to the list of
    /// what is refused.
    #[test]
    fn the_list_lets_the_caller_s_ids_be_taken_and_nothing_else_change() {
        let list = allow_list(Caller::new(1000, 1001));
        assert_eq!(list.unmade(), None);
        assert_eq!(list.unsaid(), None);
        assert_eq!(list.refused(), None);
        for (name, effective) in [("setresuid", 1000), ("setresgid", 1001)] {
            let conditions = list.restriction(call(name)).expect("restricted");
            let held: Vec<(Argument, Vec<u64>)> = conditions
                .iter()
                .map(|condition| {
                    (
                        condition.argument,
                        condition.values.iter().copied().collect(),
                    )
                })
                .collect();
            assert_eq!(
                held,
                [
                    (Argument::First, vec![UNCHANGED]),
                    (Argument::Second, vec![effective]),
                    (Argument::Third, vec![UNCHANGED]),
                ],
                "{name}"
            );
        }
        let ioctl = list.restriction(call("ioctl")).expect("restricted");
        assert_eq!(ioctl.len(), 1);
        assert_eq!(ioctl[0].argument, Argument::Second);
        assert_eq!(
            ioctl[0].values.iter().copied().collect::<Vec<u64>>(),
            [0xb702, 0xb704]
        );
        for refused in [
            "setuid",
            "setreuid",
            "setfsuid",
            "setfsgid",
            "setgid",
            "setregid",
            "setgroups",
            "capset",
            "prctl",
            "execve",
            "execveat",
            "socket",
            "connect",
            "ptrace",
            "unshare",
            "setns",
            "clone",
            "clone3",
            "fork",
            "vfork",
            "kill",
            "pidfd_send_signal",
        ] {
            assert!(
                list.entries()
                    .iter()
                    .all(|entry| entry.call != call(refused)),
                "{refused} is on the list"
            );
        }
        assert_eq!(UNCHANGED, u64::from(u32::MAX));
    }

    /// Verifies: REQ-ENV-40. Technique: partition. Oracle: specification.
    ///
    /// Each caller's list holds its own ids alone: two callers, each list
    /// held to its caller's ids.
    #[test]
    fn each_caller_s_list_holds_its_own_ids_alone() {
        let first = allow_list(Caller::new(1000, 1000));
        let second = allow_list(Caller::new(1001, 1002));
        let effective = |list: &atomos_confinement::system_calls::AllowList, name: &str| {
            list.restriction(call(name)).expect("restricted")[1]
                .values
                .iter()
                .copied()
                .collect::<Vec<u64>>()
        };
        assert_eq!(effective(&first, "setresuid"), [1000]);
        assert_eq!(effective(&second, "setresuid"), [1001]);
        assert_eq!(effective(&second, "setresgid"), [1002]);
        assert_ne!(first.filter(), second.filter());
    }
}

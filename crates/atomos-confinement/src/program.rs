// SPDX-License-Identifier: Apache-2.0

//! The confinement of a program action (roadmap M15.93; decision 0139 as
//! amended on 2026-12-24; the study's S-1 and S-16): every program the
//! build runs whose code atomos did not write -- a package's maintainer
//! scripts run by dpkg, a recipe's tools in the build facility, a cache
//! builder, a project's command -- runs under it. The build sandbox's
//! programs' process lays it on itself as the last thing before the first
//! program starts, and every program inherits it, as does everything a
//! program starts.
//!
//! The same layers as a helper's ([`crate::layers`]), laid by the same
//! functions -- one mechanism, not two -- and different where a program
//! action is: it runs programs, and the programs are not atomos's, so
//! nothing can be traced for a list of the calls it makes. In their
//! order:
//!
//! 1. [`limit_resources`]: each process's data -- the memory it may write,
//!    counted as it is mapped, while a reservation it may not touch is not
//!    (`RLIMIT_DATA`, not `RLIMIT_AS`, which a runtime's reservations of
//!    address space would exhaust) --, a file's size, the processes and
//!    threads of each of its users, the descriptors it may hold, its
//!    stack, and no dump of its memory, which would be a file in the tree.
//!    Each a bound, soft and hard alike, the same on every build machine
//!    but where the machine's own hard limit is lower; the descriptors and
//!    the stack a pair each, soft and hard, held exactly or refused by name
//!    where the machine's hard limit is lower (decision 0139 as amended
//!    2026-12-26). The time a program action may take is its step's limit
//!    (decision 0051), and the tree's space and inodes the bound of its
//!    upper layer (Q-308, roadmap M15.11): neither is a limit of a process.
//! 2. [`crate::layers::forbid_privileges`]: `no_new_privs` -- what a file's
//!    set-user-ID bit or capabilities would give is never given (the
//!    study's D-13a) -- and no dump.
//! 3. [`restrict_access`]: a Landlock domain that handles every right of a
//!    file of ABI 3 and grants reading, listing and running beneath the
//!    root, and making, writing and removing beneath the places the action
//!    may write; a device it makes nowhere. ABI 3 is Linux 6.2's, below
//!    the build machine's floor (Linux 6.6, Q-308): what the later ABIs
//!    add -- a device's `ioctl`, abstract sockets and signals scoped -- the
//!    sandbox's own namespaces already hold for a program action, which
//!    has no device to reach, a network and processes of its own.
//! 4. [`deny_system_calls`]: a seccomp filter that lets every call run but
//!    the ones [`denied`] names, which it answers as calls the kernel does
//!    not have (`ENOSYS`), and a socket or a pair of them of any family but
//!    `AF_UNIX`, `AF_INET`, `AF_INET6` and netlink's route protocol, which
//!    it answers as a family (`EAFNOSUPPORT`) or a netlink protocol
//!    (`EPROTONOSUPPORT`) the kernel does not have (SC-12): unmade, and
//!    failed as a program falls back from, never a success. Every number
//!    the floor kernel has no call of -- Linux 6.6, Q-308's,
//!    [`seccomp::FLOOR`] -- it answers the same way, before anything else
//!    ([`past_the_floor`]), so that a program finds the same calls on every
//!    build machine (roadmap M24.72). The calls a profile names as
//!    answered it hands to a listener, which answers them in the kernel's
//!    place (SC-12 as amended 2026-12-26): a recipe's build is given the
//!    machine its sandbox describes. A call of another architecture or of
//!    x32's ABI ends the process, as a helper's filter ends it: its numbers
//!    are not the ones the filter reads.
//!
//! A program action's denied calls are the helpers' [`REFUSED`] but for
//! what a program action is -- running a program -- and for the calls the
//! sandbox's withheld capabilities and its user namespaces' limit of nought
//! already refuse, each refusal kept the one way it is held
//! ([`LEFT_TO_THE_KERNEL`]). Sockets are left of `AF_UNIX`, `AF_INET`,
//! `AF_INET6` and netlink's route protocol alone: the sandbox's network is
//! a loopback, and every other family is kernel code a program action has
//! no use for (`AF_ALG`, `AF_PACKET`, `AF_VSOCK`, netlink's other
//! protocols). A socket refused is answered as socket(2) answers one of a
//! family or a protocol the kernel was built without, which programs
//! handle: shadow's `useradd` and `groupadd`, which a package's scripts
//! run to make its accounts, go on without the kernel's audit where its
//! socket fails so, and end where it fails as `ENOSYS`.

use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_syscall::landlock::{AccessFs, AccessNet, Handled, Scope};
use atomos_syscall::net::AddressFamily;
use atomos_syscall::net::netlink;
use atomos_syscall::seccomp::{
    self, AUDIT_ARCH_X86_64, Action, Argument, Half, Instruction, SystemCall, X32_SYSTEM_CALL_BIT,
};
use atomos_syscall_process::limit::{Resource, Rlimit};

use crate::layers::{self, Domain, Error};
use crate::system_calls::REFUSED;

/// The calls of the helpers' [`REFUSED`] a program action is not filtered
/// from, each with why: running a program, which a program action does; a
/// root of its own beneath the tree, which a build's tools make and the
/// Landlock domain holds whatever root a path is resolved from; and the
/// calls of the mount table and the namespaces, which the build sandbox
/// refuses every program action already -- `CAP_SYS_ADMIN` is out of its
/// bounding set and its user namespaces' limit is nought
/// (docs/build/sandbox-security.md, R6) -- and whose refusals its own test
/// holds as the kernel says them (`no_further_reach`); a second refusal in
/// the filter would answer first, and hide the first from its test.
pub const LEFT_TO_THE_KERNEL: &[(&str, &str)] = &[
    ("execve", "running a program is what a program action does"),
    (
        "execveat",
        "running a program is what a program action does",
    ),
    (
        "clone3",
        "a process or a thread, which a program action makes; its namespaces the sandbox's withheld capabilities and user namespaces' limit refuse",
    ),
    (
        "chroot",
        "a root of its own beneath the tree, which a build's tools make (the sandbox's own test holds it); the Landlock domain holds by the files, not their paths, and the sandbox's root is the tree",
    ),
    ("fsconfig", "a mount, which CAP_SYS_ADMIN withheld refuses"),
    ("fsmount", "a mount, which CAP_SYS_ADMIN withheld refuses"),
    ("fsopen", "a mount, which CAP_SYS_ADMIN withheld refuses"),
    ("fspick", "a mount, which CAP_SYS_ADMIN withheld refuses"),
    ("mount", "a mount, which CAP_SYS_ADMIN withheld refuses"),
    (
        "mount_setattr",
        "a mount, which CAP_SYS_ADMIN withheld refuses",
    ),
    (
        "move_mount",
        "a mount, which CAP_SYS_ADMIN withheld refuses",
    ),
    (
        "open_tree",
        "a mount copied, which CAP_SYS_ADMIN withheld refuses; without the copy, a path opened",
    ),
    (
        "pivot_root",
        "the view of the file system, which CAP_SYS_ADMIN withheld refuses",
    ),
    (
        "setns",
        "another namespace, which CAP_SYS_ADMIN withheld refuses",
    ),
    (
        "umount2",
        "a mount taken away, which CAP_SYS_ADMIN withheld refuses",
    ),
    (
        "unshare",
        "namespaces, which CAP_SYS_ADMIN withheld and the user namespaces' limit of nought refuse",
    ),
];

/// The calls a program action is filtered from, each with why: every one
/// of [`REFUSED`] but those [`LEFT_TO_THE_KERNEL`], in the order of their
/// names.
#[must_use]
pub fn denied() -> Vec<(SystemCall, &'static str)> {
    REFUSED
        .iter()
        .filter(|&&(name, _)| LEFT_TO_THE_KERNEL.iter().all(|&(left, _)| left != name))
        .filter_map(|&(name, why)| name.parse().ok().map(|call| (call, why)))
        .collect()
}

/// `socket`'s number on x86-64.
const SOCKET: u32 = 41;

/// `socketpair`'s number on x86-64.
const SOCKETPAIR: u32 = 53;

/// The bounds of a program action's resources: the first three bounds, each
/// its soft and hard limit, none above 2^63 - 1, lowered to a machine's
/// where that is lower; the last two pairs a program sees exactly, whatever
/// the machine's own, or the action is refused ([`limit_resources`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    /// The bytes of each process's data: its memory.
    pub data: u64,
    /// The bytes it may make a file grow to; a write past them ends the
    /// writer by `SIGXFSZ`.
    pub file_size: u64,
    /// The processes and threads each user of the action may have at once
    /// in the sandbox's user namespace; a `fork` past them fails with
    /// `EAGAIN`.
    pub processes: u64,
    /// The descriptors each process may hold open (`RLIMIT_NOFILE`), soft
    /// and hard: what a build sees whatever the machine's soft limit is,
    /// which is 1024 on a build VM and 524288 on a workstation.
    pub descriptors: Rlimit,
    /// The bytes of each process's stack (`RLIMIT_STACK`), soft and hard.
    pub stack: Rlimit,
}

/// What a program action is confined by.
#[derive(Debug, Clone, Copy)]
pub struct Profile<'a> {
    /// Its limits.
    pub limits: Limits,
    /// The places beneath which it may make, write and remove: the tree's
    /// root, for a program action that writes the whole tree.
    pub writable: &'a [&'a Path],
    /// The calls its filter hands to a listener rather than to the kernel,
    /// which [`confine`] gives back: what a listener answers in the action's
    /// place -- the build sandbox's `uname`, the description's machine
    /// rather than the build machine's. None for an action whose every call
    /// is the kernel's.
    pub answered: &'a [SystemCall],
}

/// The rights of reading: a file read, a directory listed, a program run.
const READING: AccessFs = AccessFs::READ_FILE
    .union(AccessFs::READ_DIR)
    .union(AccessFs::EXECUTE);

/// The rights of writing: a file written, truncated, made, linked or
/// renamed into another directory, and removed; a directory made and
/// removed; a link, a named pipe and a socket's file made. Never a device.
const WRITING: AccessFs = AccessFs::WRITE_FILE
    .union(AccessFs::TRUNCATE)
    .union(AccessFs::MAKE_REG)
    .union(AccessFs::MAKE_DIR)
    .union(AccessFs::MAKE_SYM)
    .union(AccessFs::MAKE_FIFO)
    .union(AccessFs::MAKE_SOCK)
    .union(AccessFs::REFER)
    .union(AccessFs::REMOVE_FILE)
    .union(AccessFs::REMOVE_DIR);

/// The domain of a program action: every right of a file ABI 3 names --
/// reading and writing, and making a device, which no rule grants -- and
/// no TCP port or scope, which the sandbox's namespaces hold (the
/// module's documentation says why).
const DOMAIN: Domain = Domain {
    handled: Handled {
        fs: READING
            .union(WRITING)
            .union(AccessFs::MAKE_CHAR)
            .union(AccessFs::MAKE_BLOCK),
        net: AccessNet::empty(),
        scoped: Scope::empty(),
    },
    needed: (3, "6.2"),
};

/// The first layer: `limits`' bounds, soft and hard alike, its pairs as
/// they are, and a dump's limit nought. A bound only ever lowers: where
/// this process's hard limit is below it already -- a small machine's
/// `RLIMIT_NPROC`, which the kernel derives from its memory, or one its
/// administrator set -- that limit holds, as raising it needs a capability
/// no program action has. A pair is what a build sees, and the same on
/// every machine: where this process's hard limit is below the pair's, the
/// action is refused by name, never shown a lower one.
///
/// # Errors
///
/// [`Error::Beyond`] for a limit above 2^63 - 1, before any is set;
/// [`Error::Below`] for a pair above this process's hard limit;
/// [`Error::Limit`] naming the limit the kernel refused.
pub fn limit_resources(limits: &Limits) -> Result<(), Error> {
    let pairs = [
        (Resource::Nofile, "RLIMIT_NOFILE", limits.descriptors),
        (Resource::Stack, "RLIMIT_STACK", limits.stack),
    ];
    for &(resource, word, pair) in &pairs {
        let machine = atomos_syscall_process::limit::getrlimit(resource)
            .map_err(refused(word))?
            .maximum;
        held(word, machine, pair)?;
    }
    layers::set_limits(&[
        (
            Resource::Data,
            "RLIMIT_DATA",
            lowered(Resource::Data, limits.data),
        ),
        (
            Resource::FileSize,
            "RLIMIT_FSIZE",
            lowered(Resource::FileSize, limits.file_size),
        ),
        (
            Resource::Processes,
            "RLIMIT_NPROC",
            lowered(Resource::Processes, limits.processes),
        ),
        (Resource::Core, "RLIMIT_CORE", 0),
    ])?;
    for (resource, word, pair) in pairs {
        atomos_syscall_process::limit::setrlimit(resource, pair).map_err(refused(word))?;
    }
    Ok(())
}

/// The limit `resource` names, as the kernel refused to read or set it.
fn refused(resource: &'static str) -> impl FnOnce(atomos_syscall_process::Errno) -> Error {
    move |source| Error::Limit { resource, source }
}

/// Whether the pair `limit` of the limit `resource` names can be held
/// where the machine's hard limit is `machine` -- `None` for none, as for
/// the pair: a hard limit at least the pair's, as raising one needs a
/// capability no program action has, and a lower one would show a build
/// another machine than every other build machine shows it.
///
/// # Errors
///
/// [`Error::Below`], naming the limit, the machine's and the pair's.
fn held(resource: &'static str, machine: Option<u64>, limit: Rlimit) -> Result<(), Error> {
    let below = match (machine, limit.maximum) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(machine), Some(needed)) => machine < needed,
    };
    if below {
        Err(Error::Below {
            resource,
            machine,
            needed: limit.maximum,
        })
    } else {
        Ok(())
    }
}

/// `bound`, or this process's hard limit of `resource` where that is
/// lower; `bound` where the hard limit cannot be read, which setting it
/// then says.
fn lowered(resource: Resource, bound: u64) -> u64 {
    atomos_syscall_process::limit::getrlimit(resource)
        .ok()
        .and_then(|limit| limit.maximum)
        .map_or(bound, |hard| hard.min(bound))
}

/// The third layer: a Landlock domain that grants reading, listing and
/// running beneath the root, and making, writing and removing beneath each
/// of `writable`, and nothing else of a file. Needs `no_new_privs`.
///
/// # Errors
///
/// [`Error::Landlock`] for a kernel without it, [`Error::LandlockAbi`] for
/// one below ABI 3, [`Error::Rule`] for a place that could not be opened
/// -- a link at its end is refused, never followed -- and
/// [`Error::Domain`] where the domain could not be made or entered.
pub fn restrict_access(writable: &[&Path]) -> Result<(), Error> {
    let rules: Vec<(AccessFs, &Path)> = std::iter::once((READING, Path::new("/")))
        .chain(writable.iter().map(|&place| (WRITING, place)))
        .collect();
    layers::enter_domain(&DOMAIN, &rules)
}

/// The fourth layer: the filter of [`filter`], and its listener where it
/// hands `answered` to one. Needs `no_new_privs`.
///
/// # Errors
///
/// [`Error::Filter`], with what the kernel answered.
pub fn deny_system_calls(answered: &[SystemCall]) -> Result<Option<OwnedFd>, Error> {
    let program = filter(answered);
    if answered.is_empty() {
        return seccomp::seccomp_set_mode_filter(&program)
            .map(|()| None)
            .map_err(Error::Filter);
    }
    seccomp::seccomp_set_mode_filter_listener(&program)
        .map(Some)
        .map_err(Error::Filter)
}

/// The calls of x86-64 the floor kernel does not have, as ranges of their
/// numbers, each from its first to the first past it: every number below
/// x32's bit that is no call the floor kernel, Linux 6.6 ([`seccomp::FLOOR`],
/// Q-308), has ([`SystemCall::of_the_floor`]) -- the gaps its numbering
/// left, which a later release fills as Linux 6.11 filled 335 with
/// `uretprobe`, and every number past its last call, 453. A call a later
/// kernel added answers in a program action as it does on the floor:
/// unmade, `ENOSYS`, so that a configuration's probe of it finds the same
/// on every build machine (roadmap M24.72).
#[must_use]
pub fn past_the_floor() -> Vec<(u32, u32)> {
    let mut ranges = Vec::new();
    let mut next = 0;
    for call in SystemCall::all().filter(|call| call.of_the_floor()) {
        if call.number() > next {
            ranges.push((next, call.number()));
        }
        next = call.number() + 1;
    }
    ranges.push((next, X32_SYSTEM_CALL_BIT));
    ranges
}

/// The filter of a program action: a call of another architecture or of
/// x32's ABI ends the process; a number past the floor kernel's calls
/// ([`past_the_floor`]) is answered as a call the kernel does not have;
/// each of `answered` waits for the filter's listener; `socket` and
/// `socketpair` of `AF_UNIX`,
/// `AF_INET`, `AF_INET6` or netlink's route protocol run, one of any other
/// family is answered `EAFNOSUPPORT` and one of netlink's other protocols
/// `EPROTONOSUPPORT` -- `socketpair` makes its sockets as `socket` does,
/// by the family's own code, before it pairs them; every call [`denied`]
/// names is answered as a call the kernel does not have; and every other
/// call runs.
#[must_use]
pub fn filter(answered: &[SystemCall]) -> Vec<Instruction> {
    let family = |family: AddressFamily| u32::from(family.raw());
    let mut program = vec![
        Instruction::load_architecture(),
        Instruction::jump_if_equal(AUDIT_ARCH_X86_64, 1, 0),
        Instruction::give(Action::KillProcess),
        Instruction::load_system_call(),
        Instruction::jump_if_at_least(X32_SYSTEM_CALL_BIT, 0, 1),
        Instruction::give(Action::KillProcess),
    ];
    // Each range past the floor: from its first number, and below the first
    // past it, unmade.
    for (first, past) in past_the_floor() {
        program.push(Instruction::jump_if_at_least(first, 0, 2));
        program.push(Instruction::jump_if_at_least(past, 1, 0));
        program.push(Instruction::give(Action::Unsupported));
    }
    for call in answered {
        program.push(Instruction::jump_if_equal(call.number(), 0, 1));
        program.push(Instruction::give(Action::Notify));
    }
    program.extend([
        // `socket` and `socketpair`, by the family and, for netlink, the
        // protocol: past the block, ten instructions on from the second
        // test, for every other call.
        Instruction::jump_if_equal(SOCKET, 1, 0),
        Instruction::jump_if_equal(SOCKETPAIR, 0, 10),
        Instruction::load_argument(Argument::First, Half::Low),
        Instruction::jump_if_equal(family(AddressFamily::UNIX), 7, 0),
        Instruction::jump_if_equal(family(AddressFamily::INET), 6, 0),
        Instruction::jump_if_equal(family(AddressFamily::INET6), 5, 0),
        Instruction::jump_if_equal(family(AddressFamily::NETLINK), 0, 3),
        Instruction::load_argument(Argument::Third, Half::Low),
        Instruction::jump_if_equal(netlink::ROUTE.as_raw(), 2, 0),
        Instruction::give(Action::ProtocolUnsupported),
        Instruction::give(Action::FamilyUnsupported),
        Instruction::give(Action::Allow),
    ]);
    for (call, _) in denied() {
        program.push(Instruction::jump_if_equal(call.number(), 0, 1));
        program.push(Instruction::give(Action::Unsupported));
    }
    program.push(Instruction::give(Action::Allow));
    program
}

/// The program action confined by `profile`, from the calling thread on
/// and in every process it starts after: each layer in its order, the
/// first that could not be laid said. A caller that has an error goes on
/// to no program: the run is refused. The filter's listener comes back
/// where `profile.answered` names calls, and none where it names none
/// ([`deny_system_calls`]).
///
/// # Errors
///
/// The first layer's [`Error`].
pub fn confine(profile: &Profile<'_>) -> Result<Option<OwnedFd>, Error> {
    limit_resources(&profile.limits)?;
    layers::forbid_privileges()?;
    restrict_access(profile.writable)?;
    deny_system_calls(profile.answered)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_syscall::seccomp::{Action, Instruction, SystemCall};
    use atomos_syscall_process::limit::Resource;

    use super::{
        LEFT_TO_THE_KERNEL, SOCKET, SOCKETPAIR, denied, filter, held, lowered, past_the_floor,
    };
    use crate::system_calls::REFUSED;

    /// Verifies: REQ-BUILD-723.
    ///
    /// REQ-BUILD-723 (roadmap M24.72). Technique: error guessing
    /// -- the kernel refusing a limit's read or setting, which no machine a
    /// test runs on does. Oracle: the error names the limit and keeps the
    /// kernel's answer.
    #[test]
    fn a_limit_the_kernel_refuses_is_said_by_its_name() {
        let error = super::refused("RLIMIT_NOFILE")(atomos_syscall_process::Errno::PERM);
        assert!(matches!(
            error,
            crate::layers::Error::Limit {
                resource: "RLIMIT_NOFILE",
                source: atomos_syscall_process::Errno::PERM
            }
        ));
    }

    /// Verifies: REQ-PERM-189. Technique: partition of the helpers' refused calls into the
    /// filter's and the kernel's. Oracle: `REFUSED` and `LEFT_TO_THE_KERNEL`, which together
    /// are it, each call once.
    #[test]
    fn the_denied_calls_are_the_refused_ones_but_those_left_to_the_kernel() {
        let refused: BTreeSet<&str> = REFUSED.iter().map(|&(name, _)| name).collect();
        let left: BTreeSet<&str> = LEFT_TO_THE_KERNEL.iter().map(|&(name, _)| name).collect();
        assert_eq!(left.len(), LEFT_TO_THE_KERNEL.len(), "each left once");
        assert!(left.is_subset(&refused), "{:?}", left.difference(&refused));
        let denied: BTreeSet<&str> = denied().into_iter().map(|(call, _)| call.word()).collect();
        assert_eq!(
            denied,
            refused.difference(&left).copied().collect::<BTreeSet<_>>()
        );
        // The calls the study named beside the list (report §5.2, S-1),
        // each of them the list's.
        for named in [
            "keyctl",
            "add_key",
            "request_key",
            "io_uring_setup",
            "io_uring_enter",
            "io_uring_register",
            "userfaultfd",
            "perf_event_open",
            "bpf",
            "kexec_load",
            "kexec_file_load",
            "open_by_handle_at",
        ] {
            assert!(denied.contains(named), "{named}");
        }
    }

    /// Verifies: SC-12.
    ///
    /// SC-12 for the program actions' filter. Technique:
    /// partition of its instructions. Oracle: decision 0139's SC-12 --
    /// answers of `Allow`, `KillProcess` and `Unsupported` alone, and every
    /// denied call answered `Unsupported` by its own instruction.
    #[test]
    fn the_filter_answers_a_denied_call_unsupported_and_lets_every_other_run() {
        let program = filter(&[]);
        // No call waits for a listener: nothing answers one.
        assert!(!program.contains(&Instruction::give(Action::Notify)));
        assert_eq!(program.last(), Some(&Instruction::give(Action::Allow)));
        for (call, _) in denied() {
            let at = program
                .iter()
                .position(|instruction| {
                    *instruction == Instruction::jump_if_equal(call.number(), 0, 1)
                })
                .unwrap_or_else(|| panic!("{call} is tested"));
            assert_eq!(
                program[at + 1],
                Instruction::give(Action::Unsupported),
                "{call}"
            );
        }
        let socket: SystemCall = "socket".parse().expect("known");
        assert_eq!(socket.number(), SOCKET);
        let pair: SystemCall = "socketpair".parse().expect("known");
        assert_eq!(pair.number(), SOCKETPAIR);
    }

    /// Verifies: REQ-PERM-187. Technique: boundary -- a bound above this process's hard limit,
    /// and one below it. Oracle: setrlimit(2), which refuses a hard limit raised without
    /// `CAP_SYS_RESOURCE`: the lower of the two is what is set.
    #[test]
    fn a_bound_above_the_hard_limit_is_lowered_to_it_and_one_below_kept() {
        let hard = atomos_syscall_process::limit::getrlimit(Resource::Processes)
            .expect("read")
            .maximum;
        assert_eq!(
            lowered(Resource::Processes, u64::MAX),
            hard.unwrap_or(u64::MAX)
        );
        assert_eq!(lowered(Resource::Processes, 1), 1);
    }

    /// Verifies: REQ-BUILD-720. Technique: equivalence classes of x86-64's
    /// numbers below x32's bit -- a call of the floor's table, a gap in its
    /// numbering, a number past its last. Oracle: Linux 6.6's
    /// `syscall_64.tbl` (Q-308): calls 0 to 334 and 424 to 453, nothing else.
    #[test]
    fn past_the_floor_is_every_number_the_floor_s_table_has_no_call_of() {
        assert_eq!(
            past_the_floor(),
            [
                (335, 424),
                (454, atomos_syscall::seccomp::X32_SYSTEM_CALL_BIT)
            ]
        );
        assert_eq!(atomos_syscall::seccomp::FLOOR, (6, 6));
    }

    /// What the filter `program` answers a call `number` of `architecture`
    /// with every argument nought: classic BPF run as the kernel runs it over
    /// `struct seccomp_data` (its number at 0, its architecture at 4, its
    /// arguments from 16), for the instructions the program is made of.
    fn answered_by(program: &[Instruction], number: u32, architecture: u32) -> u32 {
        let code = |instruction: Instruction| instruction.parts().0;
        let load = code(Instruction::load_system_call());
        let equal = code(Instruction::jump_if_equal(0, 0, 0));
        let at_least = code(Instruction::jump_if_at_least(0, 0, 0));
        let give = code(Instruction::give(Action::Allow));
        let mut accumulator = 0;
        let mut at = 0;
        loop {
            let (operation, if_true, if_false, constant) =
                program.get(at).expect("a filter ends in a return").parts();
            at += 1;
            let jump = |taken: bool| usize::from(if taken { if_true } else { if_false });
            if operation == load {
                accumulator = match constant {
                    0 => number,
                    4 => architecture,
                    _ => 0,
                };
            } else if operation == equal {
                at += jump(accumulator == constant);
            } else if operation == at_least {
                at += jump(accumulator >= constant);
            } else {
                assert_eq!(operation, give, "an instruction this test does not run");
                return constant;
            }
        }
    }

    /// Verifies: REQ-BUILD-720, REQ-BUILD-721. Technique: boundary -- the
    /// first and last number of each range past the floor and the numbers
    /// either side of it, x32's bit, another architecture, an answered
    /// call, and a socket of no family. Oracle: classic BPF's semantics run over the filter
    /// ([`answered_by`]) against Linux 6.6's table: a number it has no
    /// call of is `Unsupported` whatever the kernel running it has.
    #[test]
    fn the_filter_answers_each_number_as_the_floor_s_table_says() {
        let uname: SystemCall = "uname".parse().expect("a call");
        let program = filter(&[uname]);
        let action = |action: Action| Instruction::give(action).parts().3;
        let x86_64 = atomos_syscall::seccomp::AUDIT_ARCH_X86_64;
        let unsupported = action(Action::Unsupported);
        let allowed = action(Action::Allow);
        for (number, wanted) in [
            (0, allowed),
            (334, allowed),
            (335, unsupported),
            (423, unsupported),
            (424, allowed),
            (453, allowed),
            (454, unsupported),
            (462, unsupported),
            (463, unsupported),
            (0x3fff_ffff, unsupported),
            (super::X32_SYSTEM_CALL_BIT, action(Action::KillProcess)),
            (uname.number(), action(Action::Notify)),
            // Every argument nought: `AF_UNSPEC`, a family no program has.
            (super::SOCKET, action(Action::FamilyUnsupported)),
        ] {
            assert_eq!(answered_by(&program, number, x86_64), wanted, "{number}");
        }
        assert_eq!(
            answered_by(&program, 0, 0x4000_0003),
            action(Action::KillProcess)
        );
        assert_eq!(answered_by(&filter(&[]), uname.number(), x86_64), allowed);
    }

    /// Verifies: REQ-BUILD-720, REQ-BUILD-721. Technique: partition of the
    /// filter's instructions. Oracle: classic BPF's jumps over the program
    /// -- each range past the floor answered `Unsupported` between its
    /// bounds, each answered call handed to the listener by its own
    /// instruction, and both before any call of the floor is let run.
    #[test]
    fn a_number_past_the_floor_is_unsupported_and_an_answered_call_notified() {
        let uname: SystemCall = "uname".parse().expect("known");
        let program = filter(&[uname]);
        for (first, past) in past_the_floor() {
            let at = program
                .iter()
                .position(|instruction| *instruction == Instruction::jump_if_at_least(first, 0, 2))
                .ok_or(first)
                .expect("each range past the floor is tested");
            assert_eq!(program[at + 1], Instruction::jump_if_at_least(past, 1, 0));
            assert_eq!(program[at + 2], Instruction::give(Action::Unsupported));
        }
        let at = program
            .iter()
            .position(|instruction| {
                *instruction == Instruction::jump_if_equal(uname.number(), 0, 1)
            })
            .expect("uname is tested");
        assert_eq!(program[at + 1], Instruction::give(Action::Notify));
        let first_allowed = program
            .iter()
            .position(|instruction| *instruction == Instruction::give(Action::Allow))
            .expect("a call runs");
        assert!(at < first_allowed);
        assert_eq!(
            program
                .iter()
                .filter(|instruction| **instruction == Instruction::give(Action::Notify))
                .count(),
            1
        );
    }

    /// Verifies: REQ-BUILD-723. Technique: boundary -- a machine's hard
    /// limit below, at and above a pair's, and none on either side. Oracle:
    /// setrlimit(2), which refuses a hard limit raised without
    /// `CAP_SYS_RESOURCE`: a pair is held where the machine's is at least
    /// its own, and refused by name, never lowered, where it is not.
    #[test]
    fn a_pair_above_the_machine_s_hard_limit_is_refused_never_lowered() {
        use atomos_syscall_process::limit::Rlimit;

        use crate::layers::Error;

        let pair = |hard: Option<u64>| Rlimit {
            current: Some(1024),
            maximum: hard,
        };
        let open = pair(Some(1 << 19));
        assert!(held("RLIMIT_NOFILE", Some(1 << 19), open).is_ok());
        assert!(held("RLIMIT_NOFILE", Some(1 << 20), open).is_ok());
        assert!(held("RLIMIT_NOFILE", None, open).is_ok());
        assert!(held("RLIMIT_STACK", None, pair(None)).is_ok());
        let refused = held("RLIMIT_NOFILE", Some(4096), open).expect_err("below");
        assert!(matches!(
            refused,
            Error::Below {
                resource: "RLIMIT_NOFILE",
                machine: Some(4096),
                needed: Some(524_288),
            }
        ));
        assert_eq!(
            atomos_error::said(&refused),
            "this machine's hard limit of RLIMIT_NOFILE is 4096, below the 524288 every build has: \
             start the build with that hard limit or more (systemd's `LimitNOFILE=` and \
             `LimitSTACK=`, a shell's `ulimit -H`), for a build is never shown a lower one"
        );
        assert!(matches!(
            held("RLIMIT_STACK", Some(8 << 20), pair(None)),
            Err(Error::Below {
                machine: Some(8_388_608),
                needed: None,
                ..
            })
        ));
    }
}

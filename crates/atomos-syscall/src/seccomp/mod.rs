// SPDX-License-Identifier: Apache-2.0
//
// atomos's own: rustix has no seccomp (decision 0139).

//! seccomp(2): a filter the kernel runs before each system call of the
//! thread that installed it -- and of every thread and process it starts
//! after -- which lets the call run, ends the process, or hands the call to
//! a listener that lets it run.
//!
//! A filter is a classic BPF program over the call's `seccomp_data`. Its
//! instructions are the few [`Instruction`] makes -- the call's number and
//! architecture loaded, jumps on constants, an [`Action`] returned -- and no
//! other, so that no filter can make a call seem to succeed that never ran
//! (SC-12). A thread may install one only with `no_new_privs` set, or with
//! `CAP_SYS_ADMIN`; filters stack, and the strictest answer of all of them
//! is taken.

mod table;

use std::fmt;
use std::os::fd::{AsFd, OwnedFd};
use std::str::FromStr;

use atomos_syscall_process::Errno;

use crate::raw;

/// `AUDIT_ARCH_X86_64`: the architecture a call of x86-64's 64-bit ABI is
/// made in, as `seccomp_data` says it.
pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;

/// `__X32_SYSCALL_BIT`: set in the number of a call of the x32 ABI, which
/// is made in x86-64's architecture too and must be told apart by it.
pub const X32_SYSTEM_CALL_BIT: u32 = 0x4000_0000;

/// A system call of x86-64's 64-bit ABI that Linux 6.12 knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemCall(usize);

impl SystemCall {
    /// The call of a number, where Linux 6.12 knows one by it.
    #[must_use]
    pub fn from_number(number: u32) -> Option<Self> {
        table::SYSTEM_CALLS
            .binary_search_by_key(&number, |&(_, known)| known)
            .ok()
            .map(Self)
    }

    /// Its number.
    #[must_use]
    pub const fn number(self) -> u32 {
        table::SYSTEM_CALLS[self.0].1
    }

    /// Its name, as its manual page and the kernel's table write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        table::SYSTEM_CALLS[self.0].0
    }
}

impl fmt::Display for SystemCall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A name no system call of x86-64 that Linux 6.12 knows has.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{name:?} is no system call that Linux 6.12 knows on x86-64")]
pub struct Unknown {
    /// The name.
    pub name: String,
}

impl FromStr for SystemCall {
    type Err = Unknown;

    fn from_str(name: &str) -> Result<Self, Unknown> {
        table::SYSTEM_CALLS
            .iter()
            .position(|&(known, _)| known == name)
            .map(Self)
            .ok_or_else(|| Unknown {
                name: name.to_owned(),
            })
    }
}

/// What a filter answers for a call, `SECCOMP_RET_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// `SECCOMP_RET_ALLOW`: the call runs.
    Allow,
    /// `SECCOMP_RET_KILL_PROCESS`: the process ends at once by `SIGSYS`,
    /// the call not made.
    KillProcess,
    /// `SECCOMP_RET_USER_NOTIF`: the call waits until a listener of the
    /// filter lets it run ([`seccomp_notify_continue`]); with no listener,
    /// it fails with `ENOSYS`.
    Notify,
    /// `SECCOMP_RET_ERRNO` with `ENOSYS`: the call fails, unmade, as one
    /// the kernel does not have -- what a C library falls back from to an
    /// older call (glibc's `clone3` to `clone`). Never another number, and
    /// never nought: no answer of a filter's makes a call seem to have
    /// succeeded that never ran (SC-12).
    Unsupported,
    /// `SECCOMP_RET_ERRNO` with `EAFNOSUPPORT`: a socket of a family the
    /// kernel does not have, as socket(2) answers one of a family it was
    /// built without -- what a program asking for one handles, where it
    /// would take `ENOSYS` from `socket` for a broken system (decision
    /// 0139, amended 2026-12-24). Fixed and nonzero, as [`Self::Unsupported`].
    FamilyUnsupported,
    /// `SECCOMP_RET_ERRNO` with `EPROTONOSUPPORT`: a socket of a protocol
    /// its family does not have, as netlink(7) answers one of a protocol
    /// the kernel was built without. Fixed and nonzero, as
    /// [`Self::Unsupported`].
    ProtocolUnsupported,
}

impl Action {
    /// The value the program returns.
    const fn raw(self) -> u32 {
        match self {
            Self::Allow => libc::SECCOMP_RET_ALLOW,
            Self::KillProcess => libc::SECCOMP_RET_KILL_PROCESS,
            Self::Notify => libc::SECCOMP_RET_USER_NOTIF,
            Self::Unsupported => libc::SECCOMP_RET_ERRNO | libc::ENOSYS.cast_unsigned(),
            Self::FamilyUnsupported => libc::SECCOMP_RET_ERRNO | libc::EAFNOSUPPORT.cast_unsigned(),
            Self::ProtocolUnsupported => {
                libc::SECCOMP_RET_ERRNO | libc::EPROTONOSUPPORT.cast_unsigned()
            }
        }
    }
}

/// `BPF_LD | BPF_W | BPF_ABS`: a word of `seccomp_data` loaded.
const LOAD_WORD: u16 = 0x20;
/// `BPF_JMP | BPF_JEQ | BPF_K`: a jump where the word equals a constant.
const JUMP_IF_EQUAL: u16 = 0x15;
/// `BPF_JMP | BPF_JGE | BPF_K`: a jump where it is at least a constant.
const JUMP_IF_AT_LEAST: u16 = 0x35;
/// `BPF_RET | BPF_K`: a constant returned.
const RETURN: u16 = 0x06;
/// `BPF_ALU | BPF_AND | BPF_K`: the word loaded masked by a constant.
const AND: u16 = 0x54;
/// `offsetof(struct seccomp_data, nr)`.
const SYSTEM_CALL_OFFSET: u32 = 0;
/// `offsetof(struct seccomp_data, arch)`.
const ARCHITECTURE_OFFSET: u32 = 4;
/// `offsetof(struct seccomp_data, args)`: the first argument, its low word
/// first on a little-endian processor.
const FIRST_ARGUMENT_OFFSET: u32 = 16;
/// `offsetof(struct seccomp_data, args[1])`: the second argument, eight
/// bytes on.
const SECOND_ARGUMENT_OFFSET: u32 = FIRST_ARGUMENT_OFFSET + 8;
/// `offsetof(struct seccomp_data, args[2])`: the third argument, sixteen
/// bytes on.
const THIRD_ARGUMENT_OFFSET: u32 = FIRST_ARGUMENT_OFFSET + 16;

/// One instruction of a filter, `struct sock_filter`: only the kinds a
/// filter of atomos's is made of (SC-12) -- loads of the call's number, its
/// architecture, its first argument and the low halves of its second and
/// third, a mask of what was loaded, jumps on constants, and returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Instruction {
    code: u16,
    jump_if_true: u8,
    jump_if_false: u8,
    constant: u32,
}

impl Instruction {
    /// The architecture the call is made in, loaded.
    #[must_use]
    pub const fn load_architecture() -> Self {
        Self::of(LOAD_WORD, ARCHITECTURE_OFFSET, 0, 0)
    }

    /// The call's number, loaded.
    #[must_use]
    pub const fn load_system_call() -> Self {
        Self::of(LOAD_WORD, SYSTEM_CALL_OFFSET, 0, 0)
    }

    /// The low 32 bits of the call's first argument, loaded.
    #[must_use]
    pub const fn load_first_argument_low() -> Self {
        Self::of(LOAD_WORD, FIRST_ARGUMENT_OFFSET, 0, 0)
    }

    /// The high 32 bits of the call's first argument, loaded.
    #[must_use]
    pub const fn load_first_argument_high() -> Self {
        Self::of(LOAD_WORD, FIRST_ARGUMENT_OFFSET + 4, 0, 0)
    }

    /// The low 32 bits of the call's second argument, loaded: all of it
    /// the kernel reads where the argument is an `unsigned int`, as
    /// `ioctl`'s request is (decision 0293).
    #[must_use]
    pub const fn load_second_argument_low() -> Self {
        Self::of(LOAD_WORD, SECOND_ARGUMENT_OFFSET, 0, 0)
    }

    /// The low 32 bits of the call's third argument, loaded: all of it the
    /// kernel reads where the argument is an `int`, as `socket`'s protocol
    /// is -- which of netlink's families a socket speaks (the program
    /// actions' filter, decision 0139's amendment of 2026-12-24).
    #[must_use]
    pub const fn load_third_argument_low() -> Self {
        Self::of(LOAD_WORD, THIRD_ARGUMENT_OFFSET, 0, 0)
    }

    /// What was loaded, its bits outside `mask` cleared.
    #[must_use]
    pub const fn and(mask: u32) -> Self {
        Self::of(AND, mask, 0, 0)
    }

    /// On past `if_true` instructions where what was loaded is `value`,
    /// past `if_false` where not.
    #[must_use]
    pub const fn jump_if_equal(value: u32, if_true: u8, if_false: u8) -> Self {
        Self::of(JUMP_IF_EQUAL, value, if_true, if_false)
    }

    /// On past `if_true` instructions where what was loaded is at least
    /// `value`, past `if_false` where not.
    #[must_use]
    pub const fn jump_if_at_least(value: u32, if_true: u8, if_false: u8) -> Self {
        Self::of(JUMP_IF_AT_LEAST, value, if_true, if_false)
    }

    /// The filter's answer for the call.
    #[must_use]
    pub const fn give(action: Action) -> Self {
        Self::of(RETURN, action.raw(), 0, 0)
    }

    /// An instruction of its four fields.
    const fn of(code: u16, constant: u32, jump_if_true: u8, jump_if_false: u8) -> Self {
        Self {
            code,
            jump_if_true,
            jump_if_false,
            constant,
        }
    }

    /// The instruction as the kernel reads it.
    const fn raw(self) -> libc::sock_filter {
        libc::sock_filter {
            code: self.code,
            jt: self.jump_if_true,
            jf: self.jump_if_false,
            k: self.constant,
        }
    }
}

/// The program as the kernel reads it.
fn raw_program(program: &[Instruction]) -> Vec<libc::sock_filter> {
    program
        .iter()
        .map(|instruction| instruction.raw())
        .collect()
}

/// `seccomp(SECCOMP_SET_MODE_FILTER)`: `program` installed as a filter of
/// the calling thread, for good.
///
/// # Errors
///
/// What the kernel answered: [`Errno::ACCESS`] without `no_new_privs`,
/// [`Errno::INVAL`] for a program that jumps out of itself or ends without
/// an answer, or that is empty or longer than 4,096 instructions.
pub fn seccomp_set_mode_filter(program: &[Instruction]) -> Result<(), Errno> {
    raw::seccomp::install(&raw_program(program))
}

/// `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER)`: as
/// [`seccomp_set_mode_filter`], and the listener every call the filter
/// answers [`Action::Notify`] for is handed to, close-on-exec. Once no
/// thread uses the filter any more, the listener polls as hung up.
///
/// # Errors
///
/// As [`seccomp_set_mode_filter`]; [`Errno::BUSY`] where a filter the
/// thread is under already has a listener.
pub fn seccomp_set_mode_filter_listener(program: &[Instruction]) -> Result<OwnedFd, Errno> {
    raw::seccomp::install_with_listener(&raw_program(program))
}

/// A call a filtered thread waits in, `struct seccomp_notif`, as the
/// listener received it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Notification {
    /// The notification's ID, which [`seccomp_notify_continue`] answers.
    pub id: u64,
    /// The thread that made the call, in the listener's PID namespace.
    pub pid: u32,
    /// The call's number.
    pub number: i32,
    /// The architecture it was made in.
    pub architecture: u32,
}

/// `ioctl(SECCOMP_IOCTL_NOTIF_RECV)`: the next call a filtered thread waits
/// in; waits until there is one.
///
/// # Errors
///
/// What the kernel answered: `ENOENT` where the thread was gone before the
/// call was received.
pub fn seccomp_notify_receive(listener: impl AsFd) -> Result<Notification, Errno> {
    let notification = raw::seccomp::notify_receive(listener.as_fd())?;
    Ok(Notification {
        id: notification.id,
        pid: notification.pid,
        number: notification.data.nr,
        architecture: notification.data.arch,
    })
}

/// `ioctl(SECCOMP_IOCTL_NOTIF_SEND)` with
/// `SECCOMP_USER_NOTIF_FLAG_CONTINUE`: the call notification `id` stands
/// for made, as though the filter had let it run. The one answer given: a
/// listener of atomos's watches, it never answers for the kernel (SC-12).
///
/// # Errors
///
/// What the kernel answered: `ENOENT` where the thread is gone or has
/// taken an answer already, `EINPROGRESS` where it was answered and has not
/// yet taken it.
pub fn seccomp_notify_continue(listener: impl AsFd, id: u64) -> Result<(), Errno> {
    raw::seccomp::notify_continue(listener.as_fd(), id)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::os::fd::OwnedFd;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicI32, Ordering};

    use atomos_syscall_process::Errno;

    use super::{
        AUDIT_ARCH_X86_64, Action, Instruction, Notification, SystemCall, Unknown,
        X32_SYSTEM_CALL_BIT, seccomp_notify_continue, seccomp_notify_receive,
        seccomp_set_mode_filter, seccomp_set_mode_filter_listener, table,
    };
    use crate::event::{PollFd, PollFlags, poll};
    use crate::raw::process::forked;
    use crate::time::Timespec;

    #[test]
    fn every_call_is_the_kernel_s_number_by_its_name_and_none_is_missing() {
        use linux_raw_sys::general as kernel;
        let names: BTreeSet<&str> = table::SYSTEM_CALLS.iter().map(|&(name, _)| name).collect();
        assert_eq!(names.len(), table::SYSTEM_CALLS.len(), "a name twice");
        assert!(
            table::SYSTEM_CALLS
                .windows(2)
                .all(|pair| pair[0].1 < pair[1].1),
            "in the order of their numbers"
        );
        // Linux 6.12's last call is mseal, 462; every number the kernel's
        // headers give up to it is in the table, and the same.
        for (name, number) in [
            ("read", kernel::__NR_read),
            ("openat", kernel::__NR_openat),
            ("execve", kernel::__NR_execve),
            ("socket", kernel::__NR_socket),
            ("exit_group", kernel::__NR_exit_group),
            ("seccomp", kernel::__NR_seccomp),
            (
                "landlock_restrict_self",
                kernel::__NR_landlock_restrict_self,
            ),
            ("mseal", kernel::__NR_mseal),
        ] {
            let call: SystemCall = name.parse().expect("known");
            assert_eq!(call.number(), number, "{name}");
            assert_eq!(call.word(), name);
            assert_eq!(call.to_string(), name);
            assert_eq!(SystemCall::from_number(number), Some(call));
        }
        assert_eq!(
            table::SYSTEM_CALLS.last().map(|&(_, number)| number),
            Some(kernel::__NR_mseal)
        );
        assert_eq!(table::SYSTEM_CALLS.len(), 375);
        assert_eq!(SystemCall::from_number(463), None);
        assert_eq!(SystemCall::from_number(X32_SYSTEM_CALL_BIT), None);
    }

    #[test]
    fn a_name_no_call_has_is_refused_by_name() {
        assert_eq!(
            "opne".parse::<SystemCall>(),
            Err(Unknown {
                name: "opne".to_owned()
            })
        );
        assert_eq!(
            Unknown {
                name: "opne".to_owned()
            }
            .to_string(),
            "\"opne\" is no system call that Linux 6.12 knows on x86-64"
        );
    }

    /// The instructions a filter is made of are the kernel's codes and offsets:
    /// loads of the call's number and architecture, jumps on constants, and
    /// returns of the actions `Action` names.
    ///
    /// Verifies: SC-12
    #[test]
    fn the_instructions_are_the_kernel_s_codes_and_offsets() {
        use linux_raw_sys::ptrace as kernel;
        let code = |instruction: Instruction| u32::from(instruction.raw().code);
        assert_eq!(
            code(Instruction::load_system_call()),
            kernel::BPF_LD | kernel::BPF_W | kernel::BPF_ABS
        );
        assert_eq!(
            code(Instruction::jump_if_equal(1, 2, 3)),
            kernel::BPF_JMP | kernel::BPF_JEQ | kernel::BPF_K
        );
        assert_eq!(
            code(Instruction::jump_if_at_least(1, 2, 3)),
            kernel::BPF_JMP | kernel::BPF_JGE | kernel::BPF_K
        );
        assert_eq!(
            code(Instruction::give(Action::Allow)),
            kernel::BPF_RET | kernel::BPF_K
        );
        assert_eq!(
            code(Instruction::and(0xff)),
            kernel::BPF_ALU | kernel::BPF_AND | kernel::BPF_K
        );
        assert_eq!(Instruction::and(0xff).raw().k, 0xff);
        let arguments =
            u32::try_from(std::mem::offset_of!(kernel::seccomp_data, args)).expect("small");
        for (load, offset) in [
            (Instruction::load_first_argument_low(), arguments),
            (Instruction::load_first_argument_high(), arguments + 4),
            (Instruction::load_second_argument_low(), arguments + 8),
            (Instruction::load_third_argument_low(), arguments + 16),
        ] {
            assert_eq!(
                u32::from(load.raw().code),
                kernel::BPF_LD | kernel::BPF_W | kernel::BPF_ABS
            );
            assert_eq!(load.raw().k, offset);
        }
        let jump = Instruction::jump_if_equal(7, 2, 3).raw();
        assert_eq!((jump.k, jump.jt, jump.jf), (7, 2, 3));
        assert_eq!(
            Instruction::load_system_call().raw().k,
            u32::try_from(std::mem::offset_of!(kernel::seccomp_data, nr)).expect("small")
        );
        assert_eq!(
            Instruction::load_architecture().raw().k,
            u32::try_from(std::mem::offset_of!(kernel::seccomp_data, arch)).expect("small")
        );
        assert_eq!(AUDIT_ARCH_X86_64, kernel::AUDIT_ARCH_X86_64);
        for (action, value) in [
            (Action::Allow, kernel::SECCOMP_RET_ALLOW),
            (Action::KillProcess, kernel::SECCOMP_RET_KILL_PROCESS),
            (Action::Notify, kernel::SECCOMP_RET_USER_NOTIF),
            // ENOSYS is 38, 0x26 (asm-generic/errno.h).
            (Action::Unsupported, kernel::SECCOMP_RET_ERRNO | 0x26),
        ] {
            assert_eq!(Instruction::give(action).raw().k, value, "{action:?}");
        }
    }

    /// A filter that answers `matched` for `call` and lets every other run.
    fn answering(call: &str, matched: Action) -> [Instruction; 4] {
        let call: SystemCall = call.parse().expect("known");
        [
            Instruction::load_system_call(),
            Instruction::jump_if_equal(call.number(), 0, 1),
            Instruction::give(matched),
            Instruction::give(Action::Allow),
        ]
    }

    /// A call the filter refuses ends the process, and one it lets through runs
    /// and answers as it would without the filter.
    ///
    /// Verifies: SC-12
    #[test]
    fn a_refused_call_ends_the_process_and_an_allowed_one_runs() {
        let status = forked(|| {
            crate::thread::set_no_new_privs(true).is_ok()
                && seccomp_set_mode_filter(&answering("getppid", Action::KillProcess)).is_ok()
                && {
                    let _ = std::os::unix::process::parent_id();
                    false
                }
        });
        assert!(libc::WIFSIGNALED(status), "{status:#x}");
        assert_eq!(libc::WTERMSIG(status), libc::SIGSYS);
        // A filter of this thread alone, which lets everything it makes run.
        let allowed = std::thread::spawn(|| {
            crate::thread::set_no_new_privs(true).expect("set");
            seccomp_set_mode_filter(&answering("getppid", Action::Allow))
                .map(|()| std::os::unix::process::parent_id())
        })
        .join()
        .expect("the thread ended");
        assert_eq!(allowed, Ok(std::os::unix::process::parent_id()));
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test duplicates a standard stream's descriptor, writing nothing (CONTRIBUTING.md §6b)"
    )]
    fn a_call_is_told_by_its_first_argument_and_one_answered_unsupported_is_unmade() {
        // `fcntl` -- which `io::dup` copies a descriptor by -- of the
        // standard error alone runs; of any other descriptor -- the
        // standard input among them, or a number whose high word is set --
        // it fails as a call the kernel does not have.
        let fcntl: SystemCall = "fcntl".parse().expect("known");
        let filter = [
            Instruction::load_system_call(),
            Instruction::jump_if_equal(fcntl.number(), 0, 6),
            Instruction::load_first_argument_high(),
            Instruction::jump_if_equal(0, 0, 3),
            Instruction::load_first_argument_low(),
            Instruction::and(0xffff),
            Instruction::jump_if_equal(2, 1, 0),
            Instruction::give(Action::Unsupported),
            Instruction::give(Action::Allow),
        ];
        let answers = std::thread::spawn(move || {
            crate::thread::set_no_new_privs(true).expect("set");
            seccomp_set_mode_filter(&filter).expect("installed");
            let error = crate::io::dup(std::io::stderr()).map(drop);
            let input = crate::io::dup(std::io::stdin()).map(drop);
            (error, input)
        })
        .join()
        .expect("the thread ended");
        assert_eq!(answers, (Ok(()), Err(Errno::NOSYS)));
    }

    #[test]
    fn a_call_is_told_by_the_low_half_of_its_second_argument() {
        // `fcntl` by its command: `F_DUPFD_CLOEXEC`, which `io::dup`
        // copies a descriptor by, fails as a call the kernel does not have;
        // `F_GETFL` runs.
        let fcntl: SystemCall = "fcntl".parse().expect("known");
        let duplicate = u32::try_from(libc::F_DUPFD_CLOEXEC).expect("positive");
        let filter = [
            Instruction::load_system_call(),
            Instruction::jump_if_equal(fcntl.number(), 0, 3),
            Instruction::load_second_argument_low(),
            Instruction::jump_if_equal(duplicate, 0, 1),
            Instruction::give(Action::Unsupported),
            Instruction::give(Action::Allow),
        ];
        // A descriptor of the test's own, opened before the filter is laid.
        let null = std::fs::File::open("/dev/null").expect("/dev/null");
        let answers = std::thread::spawn(move || {
            crate::thread::set_no_new_privs(true).expect("set");
            seccomp_set_mode_filter(&filter).expect("installed");
            let copied = crate::io::dup(&null).map(drop);
            let flags = crate::fs::fcntl_getfl(&null).map(drop);
            (copied, flags)
        })
        .join()
        .expect("the thread ended");
        assert_eq!(answers, (Err(Errno::NOSYS), Ok(())));
    }

    /// Verifies: SC-12 (the load of the third argument, decision 0139's
    /// amendment of 2026-12-24). Technique: partition -- netlink's route
    /// family, and another (the kernel's events). Oracle: socket(2), whose
    /// third argument is the protocol.
    #[test]
    fn a_call_is_told_by_the_low_half_of_its_third_argument() {
        let socket: SystemCall = "socket".parse().expect("known");
        let route = u32::try_from(libc::NETLINK_ROUTE).expect("positive");
        let filter = [
            Instruction::load_system_call(),
            Instruction::jump_if_equal(socket.number(), 0, 3),
            Instruction::load_third_argument_low(),
            Instruction::jump_if_equal(route, 1, 0),
            Instruction::give(Action::Unsupported),
            Instruction::give(Action::Allow),
        ];
        let answers = std::thread::spawn(move || {
            crate::thread::set_no_new_privs(true).expect("set");
            seccomp_set_mode_filter(&filter).expect("installed");
            let opened = |protocol| {
                crate::net::netlink::socket(protocol, crate::net::Waiting::Returns).map(drop)
            };
            (
                opened(crate::net::netlink::ROUTE),
                opened(crate::net::netlink::KOBJECT_UEVENT),
            )
        })
        .join()
        .expect("the thread ended");
        assert_eq!(answers, (Ok(()), Err(Errno::NOSYS)));
    }

    /// Verifies: SC-12 (the answers of a socket refused, decision 0139's
    /// amendment of 2026-12-24). Technique: partition -- a family refused,
    /// a netlink protocol refused, and one let run. Oracle: socket(2) and
    /// netlink(7): `EAFNOSUPPORT` for a family the kernel lacks,
    /// `EPROTONOSUPPORT` for a protocol it lacks.
    #[test]
    fn a_socket_refused_is_answered_as_a_family_or_a_protocol_the_kernel_lacks() {
        use crate::net::{AddressFamily, SocketType, netlink};

        let socket: SystemCall = "socket".parse().expect("known");
        let raw = |value: i32| u32::try_from(value).expect("positive");
        let filter = [
            Instruction::load_system_call(),
            Instruction::jump_if_equal(socket.number(), 0, 7),
            Instruction::load_first_argument_low(),
            Instruction::jump_if_equal(raw(libc::AF_NETLINK), 0, 3),
            Instruction::load_third_argument_low(),
            Instruction::jump_if_equal(raw(libc::NETLINK_ROUTE), 3, 0),
            Instruction::give(Action::ProtocolUnsupported),
            Instruction::jump_if_equal(raw(libc::AF_UNIX), 1, 0),
            Instruction::give(Action::FamilyUnsupported),
            Instruction::give(Action::Allow),
        ];
        let answers = std::thread::spawn(move || {
            crate::thread::set_no_new_privs(true).expect("set");
            seccomp_set_mode_filter(&filter).expect("installed");
            let of = |family, kind| crate::net::socket(family, kind, None).map(drop);
            let netlink =
                |protocol| netlink::socket(protocol, crate::net::Waiting::Returns).map(drop);
            [
                of(AddressFamily::UNIX, SocketType::DGRAM),
                of(AddressFamily::ALG, SocketType::SEQPACKET),
                netlink(netlink::ROUTE),
                netlink(netlink::KOBJECT_UEVENT),
            ]
        })
        .join()
        .expect("the thread ended");
        assert_eq!(
            answers,
            [
                Ok(()),
                Err(Errno::from_raw_os_error(libc::EAFNOSUPPORT)),
                Ok(()),
                Err(Errno::from_raw_os_error(libc::EPROTONOSUPPORT)),
            ]
        );
    }

    #[test]
    fn a_filter_is_refused_without_no_new_privs_or_when_it_is_no_program() {
        let refused = std::thread::spawn(|| {
            let without = seccomp_set_mode_filter(&answering("getppid", Action::Allow));
            crate::thread::set_no_new_privs(true).expect("set");
            let empty = seccomp_set_mode_filter(&[]);
            let unended = seccomp_set_mode_filter(&[Instruction::load_system_call()]);
            let jumping = seccomp_set_mode_filter(&[
                Instruction::load_system_call(),
                Instruction::jump_if_equal(1, 9, 9),
                Instruction::give(Action::Allow),
            ]);
            let long = seccomp_set_mode_filter(&vec![
                Instruction::give(Action::Allow);
                usize::from(u16::MAX) + 1
            ]);
            let too_long = seccomp_set_mode_filter(&vec![Instruction::give(Action::Allow); 4097]);
            (without, empty, unended, jumping, long, too_long)
        })
        .join()
        .expect("the thread ended");
        assert_eq!(refused.0, Err(Errno::ACCESS));
        assert_eq!(refused.1, Err(Errno::INVAL));
        assert_eq!(refused.2, Err(Errno::INVAL));
        assert_eq!(refused.3, Err(Errno::INVAL));
        assert_eq!(refused.4, Err(Errno::INVAL));
        assert_eq!(refused.5, Err(Errno::INVAL));
    }

    #[test]
    fn a_notified_call_waits_for_the_listener_and_then_runs() {
        static LISTENER: OnceLock<OwnedFd> = OnceLock::new();
        static THREAD: AtomicI32 = AtomicI32::new(0);
        let watched = std::thread::spawn(|| {
            let thread = crate::thread::gettid().expect("its ID");
            THREAD.store(thread.as_raw_nonzero().get(), Ordering::SeqCst);
            crate::thread::set_no_new_privs(true).expect("set");
            let listener = seccomp_set_mode_filter_listener(&answering("getppid", Action::Notify))
                .expect("installed");
            // No call of this thread's between the filter and the hand-over:
            // a lock's first taker makes none.
            let _ = LISTENER.set(listener);
            let parent = std::os::unix::process::parent_id();
            let second = seccomp_set_mode_filter_listener(&answering("getppid", Action::Allow));
            (parent, second)
        });
        let listener = loop {
            if let Some(listener) = LISTENER.get() {
                break listener;
            }
            std::thread::yield_now();
        };
        let mut seen: Vec<Notification> = Vec::new();
        loop {
            let mut ready = [PollFd::new(listener, PollFlags::IN)];
            let within = Timespec {
                tv_sec: 60,
                tv_nsec: 0,
            };
            assert_eq!(
                poll(&mut ready, Some(&within)),
                Ok(1),
                "a notification or the end"
            );
            if !ready[0].revents().contains(PollFlags::IN) {
                break;
            }
            let notification = seccomp_notify_receive(listener).expect("received");
            seen.push(notification);
            seccomp_notify_continue(listener, notification.id).expect("let run");
            // Answered once, never twice: refused as answered while the
            // woken thread has not yet taken its answer, and as unknown
            // once it has -- which one is the scheduler's.
            let twice = seccomp_notify_continue(listener, notification.id);
            assert!(
                twice == Err(Errno::from_raw_os_error(libc::EINPROGRESS))
                    || twice == Err(Errno::NOENT),
                "{twice:?}"
            );
        }
        let (parent, second) = watched.join().expect("the thread ended");
        assert_eq!(parent, std::os::unix::process::parent_id());
        assert_eq!(second.map(drop), Err(Errno::BUSY));
        let thread = THREAD.load(Ordering::SeqCst).cast_unsigned();
        let getppid: SystemCall = "getppid".parse().expect("known");
        assert!(
            seen.iter().any(|notification| notification.pid == thread
                && notification.number == i32::try_from(getppid.number()).expect("small")
                && notification.architecture == AUDIT_ARCH_X86_64),
            "{seen:?}"
        );
        // A descriptor that is no listener is refused by its driver.
        let file = std::fs::File::open("/dev/null").expect("opened");
        assert_eq!(seccomp_notify_receive(&file).map(drop), Err(Errno::NOTTY));
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! rustix has no seccomp (decision 0139).
//!
//! seccomp(2): a filter the kernel runs before each system call of the
//! thread that installed it -- and of every thread and process it starts
//! after -- which lets the call run, ends the process, or hands the call to
//! a listener that lets it run.
//!
//! A filter is a classic BPF program over the call's `seccomp_data`. Its
//! instructions are the few [`Instruction`] makes -- the call's number,
//! architecture and a half of any of its arguments loaded, a mask, jumps on
//! constants, an [`Action`] returned -- and no
//! other, so that no filter can make a call seem to succeed that never ran
//! (SC-12). A thread may install one only with `no_new_privs` set, or with
//! `CAP_SYS_ADMIN`; filters stack, and the strictest answer of all of them
//! is taken.

mod table;

use std::fmt;
use std::os::fd::{AsFd, OwnedFd};
use std::str::FromStr;

use atomos_syscall_process::Errno;

use crate::raw::{
    self, BPF_JUMP_IF_AT_LEAST, BPF_JUMP_IF_EQUAL, BPF_LOAD_ABSOLUTE, BPF_RETURN, SockFilter,
};

/// `AUDIT_ARCH_X86_64`: the architecture a call of x86-64's 64-bit ABI is
/// made in, as `seccomp_data` says it.
pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;

/// `__X32_SYSCALL_BIT`: set in the number of a call of the x32 ABI, which
/// is made in x86-64's architecture too and must be told apart by it.
pub const X32_SYSTEM_CALL_BIT: u32 = 0x4000_0000;

/// The oldest release of Linux a build machine runs, `(6, 6)` (Q-308): the
/// floor a build's view of the kernel is held to (roadmap M24.72). The one
/// constant the calls a build may make ([`SystemCall::of_the_floor`]), the
/// release a build is told and the check of the running kernel
/// ([`below_the_floor`]) are all read from, so that a build looks the same
/// on every machine atomos builds on. It is also the oldest whose tmpfs
/// keeps `user.` extended attributes (commit "shmem: add support for user
/// extended attributes"): before it, overlayfs cannot mark an upper layer
/// on a tmpfs in a user namespace, and the build's sandbox cannot be laid.
pub const FLOOR: (u32, u32) = (6, 6);

/// The release of Linux a kernel's release string names: its first two
/// numbers -- `6.12` of `6.12.57+deb13-amd64` --, or none where it does not
/// begin with two numbers apart by a dot, each ASCII digits alone as the
/// kernel writes them (no sign, no space), read as the crate reads every
/// decimal number it is handed.
#[must_use]
pub fn release_of(release: &[u8]) -> Option<(u32, u32)> {
    let (major, rest) = release.split_at(release.iter().position(|&byte| byte == b'.')?);
    let minor = rest.get(1..)?;
    let digits = minor
        .iter()
        .position(|byte| !byte.is_ascii_digit())
        .unwrap_or(minor.len());
    let number = |digits: &[u8]| {
        crate::raw::start::decimal(digits).and_then(|number| u32::try_from(number).ok())
    };
    Some((number(major)?, number(minor.get(..digits)?)?))
}

/// Whether a kernel of `release` -- its release string, as `uname(2)` names
/// it -- is older than [`FLOOR`], or names no release at all: a kernel a
/// build is refused on, by name.
#[must_use]
pub fn below_the_floor(release: &[u8]) -> bool {
    release_of(release).is_none_or(|running| running < FLOOR)
}

/// A system call of x86-64's 64-bit ABI that Linux 6.12 knows.
/// Ordered by its number, as the kernel's table is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemCall {
    number: u32,
    name: &'static str,
}

impl SystemCall {
    /// The call of a row of the table.
    const fn of(&(name, number): &(&'static str, u32)) -> Self {
        Self { number, name }
    }

    /// The call of a number, where Linux 6.12 knows one by it.
    #[must_use]
    pub fn from_number(number: u32) -> Option<Self> {
        let at = table::SYSTEM_CALLS
            .binary_search_by_key(&number, |&(_, known)| known)
            .ok()?;
        table::SYSTEM_CALLS.get(at).map(Self::of)
    }

    /// Every call, in the order of their numbers.
    pub fn all() -> impl Iterator<Item = Self> {
        table::SYSTEM_CALLS.iter().map(Self::of)
    }

    /// The release of Linux the call came with, where that is later than
    /// the floor, Linux 6.6 ([`FLOOR`]); none for a call every kernel of
    /// 6.6 has.
    #[must_use]
    pub fn since(self) -> Option<(u32, u32)> {
        table::SINCE
            .iter()
            .find(|&&(name, _)| name == self.word())
            .map(|&(_, release)| release)
    }

    /// Whether the floor kernel ([`FLOOR`]) has the call.
    #[must_use]
    pub fn of_the_floor(self) -> bool {
        self.since().is_none_or(|release| release <= FLOOR)
    }

    /// Its number.
    #[must_use]
    pub const fn number(self) -> u32 {
        self.number
    }

    /// Its name, as its manual page and the kernel's table write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.name
    }
}

impl fmt::Display for SystemCall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// The name of the call a filter was asked of, as the kernel's audit record
/// of a filter's decision says it -- its architecture (`AUDIT_ARCH_*`) and
/// its number: none for a call of another architecture, of the x32 ABI, or
/// a number Linux 6.12 knows none by.
#[must_use]
pub fn name_of(architecture: u32, number: u32) -> Option<&'static str> {
    (architecture == AUDIT_ARCH_X86_64 && number & X32_SYSTEM_CALL_BIT == 0)
        .then(|| SystemCall::from_number(number))
        .flatten()
        .map(SystemCall::word)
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
            .find(|&&(known, _)| known == name)
            .map(Self::of)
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

/// `BPF_ALU | BPF_AND | BPF_K`: the word loaded masked by a constant.
const AND: u16 = 0x54;
/// `offsetof(struct seccomp_data, nr)`.
const SYSTEM_CALL_OFFSET: u32 = 0;
/// `offsetof(struct seccomp_data, arch)`.
const ARCHITECTURE_OFFSET: u32 = 4;

/// One of the six arguments a system call of x86-64 takes, `args[0]` to
/// `args[5]` of `seccomp_data`, each 64 bits wide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Argument {
    /// The first: a descriptor, for every call made on one.
    First,
    /// The second.
    Second,
    /// The third.
    Third,
    /// The fourth.
    Fourth,
    /// The fifth: the address `sendto(2)` sends to.
    Fifth,
    /// The sixth: that address's length.
    Sixth,
}

impl Argument {
    /// Every argument, first to sixth.
    pub const ALL: [Self; 6] = [
        Self::First,
        Self::Second,
        Self::Third,
        Self::Fourth,
        Self::Fifth,
        Self::Sixth,
    ];

    /// Where its `half` lies in `seccomp_data`: the arguments from
    /// `offsetof(struct seccomp_data, args)`, 16, each eight bytes on from
    /// the one before, its low word first on a little-endian processor and
    /// its high word four bytes on.
    const fn offset(self, half: Half) -> u32 {
        let low = match self {
            Self::First => 16,
            Self::Second => 24,
            Self::Third => 32,
            Self::Fourth => 40,
            Self::Fifth => 48,
            Self::Sixth => 56,
        };
        match half {
            Half::Low => low,
            Half::High => low | 4,
        }
    }
}

/// One half of a 64-bit argument, which a filter loads a word at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Half {
    /// Its low 32 bits: all of it the kernel reads where the argument is an
    /// `int` or an `unsigned int`, as a descriptor and `ioctl`'s request
    /// are (decision 0293).
    Low,
    /// Its high 32 bits.
    High,
}

/// One instruction of a filter, `struct sock_filter`: only the kinds a
/// filter of atomos's is made of (SC-12) -- loads of the call's number, its
/// architecture and a half of any of its arguments, a mask of what was
/// loaded, jumps on constants, and returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Instruction(SockFilter);

impl Instruction {
    /// The architecture the call is made in, loaded.
    #[must_use]
    pub const fn load_architecture() -> Self {
        Self::of(BPF_LOAD_ABSOLUTE, ARCHITECTURE_OFFSET, 0, 0)
    }

    /// The call's number, loaded.
    #[must_use]
    pub const fn load_system_call() -> Self {
        Self::of(BPF_LOAD_ABSOLUTE, SYSTEM_CALL_OFFSET, 0, 0)
    }

    /// One half of the call's `argument`, loaded: the low word first on a
    /// little-endian processor, the high four bytes on.
    #[must_use]
    pub const fn load_argument(argument: Argument, half: Half) -> Self {
        Self::of(BPF_LOAD_ABSOLUTE, argument.offset(half), 0, 0)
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
        Self::of(BPF_JUMP_IF_EQUAL, value, if_true, if_false)
    }

    /// On past `if_true` instructions where what was loaded is at least
    /// `value`, past `if_false` where not.
    #[must_use]
    pub const fn jump_if_at_least(value: u32, if_true: u8, if_false: u8) -> Self {
        Self::of(BPF_JUMP_IF_AT_LEAST, value, if_true, if_false)
    }

    /// The filter's answer for the call.
    #[must_use]
    pub const fn give(action: Action) -> Self {
        Self::of(BPF_RETURN, action.raw(), 0, 0)
    }

    /// Its four fields as the kernel reads them, `struct sock_filter`'s:
    /// the code, the jumps where the comparison holds and where it does
    /// not, and the constant -- so that a filter can be read back and run
    /// by a reader of its own, as a test's oracle does.
    #[must_use]
    pub const fn parts(self) -> (u16, u8, u8, u32) {
        (
            self.0.code,
            self.0.jump_if_true,
            self.0.jump_if_false,
            self.0.constant,
        )
    }

    /// An instruction of its four fields.
    const fn of(code: u16, constant: u32, jump_if_true: u8, jump_if_false: u8) -> Self {
        Self(SockFilter::of(code, constant, jump_if_true, jump_if_false))
    }
}

/// The program as the kernel reads it.
fn raw_program(program: &[Instruction]) -> Vec<libc::sock_filter> {
    raw::sock_filters(program.iter().map(|instruction| instruction.0))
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
    /// Its six arguments, as the thread made it: an address among them is
    /// one in the thread's memory, which a listener reaches through the
    /// thread's `/proc/<pid>/mem` once [`seccomp_notify_id_valid`] has
    /// said the thread still waits.
    pub arguments: [u64; 6],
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
        arguments: notification.data.args,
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

/// `ioctl(SECCOMP_IOCTL_NOTIF_SEND)` with no flag: the call notification
/// `id` stands for answered with `value`, the call not made by the kernel
/// -- the answer of a call the listener has made itself, for a world of its
/// own: the build sandbox's `uname`, written into the caller's buffer
/// before, and answered `0`, as `uname` answers. Never an error and never
/// a negative value, so that nothing answered this way is a failure the
/// kernel did not say; and a call answered so is one the listener did in
/// full, never one it skipped (SC-12, decision 0139 as amended
/// 2026-12-26).
///
/// # Errors
///
/// As [`seccomp_notify_continue`].
pub fn seccomp_notify_answer(listener: impl AsFd, id: u64, value: u32) -> Result<(), Errno> {
    raw::seccomp::notify_answer(listener.as_fd(), id, value)
}

/// `ioctl(SECCOMP_IOCTL_NOTIF_ID_VALID)`: whether the thread notification
/// `id` stands for still waits in its call -- asked after a listener
/// opened the thread's memory, so that what it opened is that thread's and
/// not a process's that took its ID after it ended (`seccomp_unotify(2)`).
///
/// # Errors
///
/// [`Errno::NOENT`] where the thread no longer waits: ended, or answered.
pub fn seccomp_notify_id_valid(listener: impl AsFd, id: u64) -> Result<(), Errno> {
    raw::seccomp::notify_id_valid(listener.as_fd(), id)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::os::fd::OwnedFd;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicI32, Ordering};

    use atomos_syscall_process::Errno;

    use super::{
        AUDIT_ARCH_X86_64, Action, Argument, Half, Instruction, Notification, SystemCall, Unknown,
        X32_SYSTEM_CALL_BIT, seccomp_notify_answer, seccomp_notify_continue,
        seccomp_notify_id_valid, seccomp_notify_receive, seccomp_set_mode_filter,
        seccomp_set_mode_filter_listener, table,
    };
    use crate::event::{PollFd, PollFlags, poll};
    use crate::time::Timespec;

    /// `instruction` as the kernel reads it.
    fn raw(instruction: Instruction) -> libc::sock_filter {
        super::raw_program(&[instruction])
            .pop()
            .expect("one instruction")
    }

    /// Verifies: roadmap M4.283 (a filter's refusal named by its call).
    /// Technique: partition over the record's architecture and number
    /// (x86-64's, a number of none, the x32 ABI's, another architecture's).
    /// Oracle: the kernel's headers' numbers (`linux-raw-sys`).
    #[test]
    fn a_recorded_call_is_named_by_its_architecture_and_number() {
        use linux_raw_sys::general as kernel;
        assert_eq!(
            super::name_of(AUDIT_ARCH_X86_64, kernel::__NR_uname),
            Some("uname")
        );
        assert_eq!(
            super::name_of(AUDIT_ARCH_X86_64, kernel::__NR_clone3),
            Some("clone3")
        );
        assert_eq!(super::name_of(AUDIT_ARCH_X86_64, 9999), None);
        assert_eq!(
            super::name_of(AUDIT_ARCH_X86_64, kernel::__NR_uname | X32_SYSTEM_CALL_BIT),
            None
        );
        // AUDIT_ARCH_AARCH64, whose numbers are another table's.
        assert_eq!(super::name_of(0xc000_00b7, kernel::__NR_uname), None);
    }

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

    /// Verifies: REQ-BUILD-720. Technique: exhaustive -- every call of the
    /// table. Oracle: the floor, Linux 6.6 (Q-308), and each later
    /// release's `syscall_64.tbl`: 6.6's last call is `map_shadow_stack`,
    /// 453; 6.7 to 6.10 add 454 to 462, and 6.11 `uretprobe`, 335.
    #[test]
    fn the_floor_s_calls_are_linux_6_6_s() {
        assert_eq!(super::FLOOR, (6, 6));
        let newer: Vec<u32> = SystemCall::all()
            .filter(|call| !call.of_the_floor())
            .map(SystemCall::number)
            .collect();
        assert_eq!(newer, [335, 454, 455, 456, 457, 458, 459, 460, 461, 462]);
        for (name, _) in table::SINCE {
            let call: SystemCall = name.parse().expect("a call of the table");
            assert!(call.since() > Some(super::FLOOR), "{name}");
        }
        let last: SystemCall = "map_shadow_stack".parse().expect("known");
        assert!(last.of_the_floor());
        assert_eq!(last.since(), None);
    }

    /// Verifies: REQ-BUILD-720. Technique: boundary -- the floor's own
    /// release, the one below it, a later one, and strings that name none,
    /// a sign or a space before a number among them. Oracle: uname(2)'s
    /// release as Debian, Fedora and a release candidate write it.
    #[test]
    fn a_kernel_below_the_floor_is_told_by_its_release() {
        use super::{below_the_floor, release_of};
        assert_eq!(release_of(b"6.12.57+deb13-amd64"), Some((6, 12)));
        assert_eq!(release_of(b"6.6.0"), Some((6, 6)));
        assert_eq!(release_of(b"6.15.4-200.fc42.x86_64"), Some((6, 15)));
        assert_eq!(release_of(b"6.8-rc1"), Some((6, 8)));
        assert_eq!(release_of(b"6"), None);
        assert_eq!(release_of(b"Linux"), None);
        // A sign, a space or no digits before or after the dot is no number
        // the kernel writes.
        for unwritten in [&b"+6.12"[..], b" 6.12", b"6.+12", b".12", b"6.", b"6.x1"] {
            assert_eq!(release_of(unwritten), None, "{unwritten:?}");
        }
        assert_eq!(release_of(b"6.12\xff"), Some((6, 12)));
        assert!(!below_the_floor(b"6.6.0"));
        assert!(!below_the_floor(b"6.12.57+deb13-amd64"));
        assert!(!below_the_floor(b"7.0.1"));
        assert!(below_the_floor(b"6.5.13"));
        assert!(below_the_floor(b"5.15.0-122-generic"));
        assert!(below_the_floor(b""));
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

    /// Verifies: SC-12, REQ-SYSCALL-8. Technique: partition. Oracle: reference.
    ///
    /// The instructions a filter is made of are the kernel's codes and offsets:
    /// loads of the call's number, its architecture and either half of each
    /// of its six arguments, jumps on constants, and returns of the actions
    /// `Action` names.
    #[test]
    fn the_instructions_are_the_kernel_s_codes_and_offsets() {
        use linux_raw_sys::ptrace as kernel;
        let code = |instruction: Instruction| u32::from(raw(instruction).code);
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
        assert_eq!(raw(Instruction::and(0xff)).k, 0xff);
        // Each argument's halves where the kernel's `seccomp_data` has
        // them: `args` an array of six 64-bit words, the low word first.
        let arguments =
            u32::try_from(std::mem::offset_of!(kernel::seccomp_data, args)).expect("small");
        let width = u32::try_from(std::mem::size_of::<u64>()).expect("small");
        let data = u32::try_from(std::mem::size_of::<kernel::seccomp_data>()).expect("small");
        for (index, argument) in (0..).zip(Argument::ALL) {
            for (half, past) in [(Half::Low, 0), (Half::High, 4)] {
                let load = raw(Instruction::load_argument(argument, half));
                assert_eq!(
                    u32::from(load.code),
                    kernel::BPF_LD | kernel::BPF_W | kernel::BPF_ABS
                );
                assert_eq!(load.k, arguments + width * index + past, "{argument:?}");
                assert!(load.k + 4 <= data, "{argument:?} lies within the data");
            }
        }
        assert_eq!(Argument::ALL.len(), 6, "x86-64's calls take six at most");
        let jump = raw(Instruction::jump_if_equal(7, 2, 3));
        assert_eq!((jump.k, jump.jt, jump.jf), (7, 2, 3));
        assert_eq!(
            Instruction::jump_if_equal(7, 2, 3).parts(),
            (jump.code, jump.jt, jump.jf, jump.k)
        );
        assert_eq!(
            raw(Instruction::load_system_call()).k,
            u32::try_from(std::mem::offset_of!(kernel::seccomp_data, nr)).expect("small")
        );
        assert_eq!(
            raw(Instruction::load_architecture()).k,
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
            assert_eq!(raw(Instruction::give(action)).k, value, "{action:?}");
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
            Instruction::load_argument(Argument::First, Half::High),
            Instruction::jump_if_equal(0, 0, 3),
            Instruction::load_argument(Argument::First, Half::Low),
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
        // `fcntl` runs to read a descriptor's own flags (`F_GETFD`) and
        // with no other command: reading its status flags (`F_GETFL`) or
        // copying it (`F_DUPFD_CLOEXEC`) fails as a call the kernel does
        // not have.
        use linux_raw_sys::general as kernel;
        let fcntl: SystemCall = "fcntl".parse().expect("known");
        let filter = [
            Instruction::load_system_call(),
            Instruction::jump_if_equal(fcntl.number(), 0, 3),
            Instruction::load_argument(Argument::Second, Half::Low),
            Instruction::jump_if_equal(kernel::F_GETFD, 1, 0),
            Instruction::give(Action::Unsupported),
            Instruction::give(Action::Allow),
        ];
        let (descriptor, _writer) = std::io::pipe().expect("a pipe");
        let answers = std::thread::spawn(move || {
            crate::thread::set_no_new_privs(true).expect("set");
            seccomp_set_mode_filter(&filter).expect("installed");
            let flags = crate::io::fcntl_getfd(&descriptor).map(drop);
            let status = crate::fs::fcntl_getfl(&descriptor).map(drop);
            let copy = crate::io::dup(&descriptor).map(drop);
            (flags, status, copy)
        })
        .join()
        .expect("the thread ended");
        assert_eq!(answers, (Ok(()), Err(Errno::NOSYS), Err(Errno::NOSYS)));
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
            Instruction::load_argument(Argument::Third, Half::Low),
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
            Instruction::load_argument(Argument::First, Half::Low),
            Instruction::jump_if_equal(raw(libc::AF_NETLINK), 0, 3),
            Instruction::load_argument(Argument::Third, Half::Low),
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
                Err(Errno::new(libc::EAFNOSUPPORT).expect("an error number")),
                Ok(()),
                Err(Errno::PROTONOSUPPORT),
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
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
                twice == Err(Errno::INPROGRESS) || twice == Err(Errno::NOENT),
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

    /// Every call of the table, once each and in the order of their
    /// numbers, each found again by its number and by its name (oracle:
    /// the table, which `linux-raw-sys` holds to the kernel's).
    #[test]
    fn every_call_is_listed_once_in_the_order_of_its_number() {
        let all: Vec<SystemCall> = SystemCall::all().collect();
        assert_eq!(all.len(), table::SYSTEM_CALLS.len());
        assert!(
            all.windows(2)
                .all(|pair| pair[0].number() < pair[1].number())
        );
        for call in all {
            assert_eq!(SystemCall::from_number(call.number()), Some(call));
            assert_eq!(call.word().parse::<SystemCall>(), Ok(call));
        }
    }

    /// Verifies: SC-12 (a notified call answered by the listener with the
    /// call's own answer, decision 0139 as amended 2026-12-26). Technique:
    /// example -- `uname`, its buffer written through the thread's memory
    /// and answered `0`; and the notification's ID no longer valid once
    /// answered. Oracle: uname(2), whose success writes the structure and
    /// returns nought, and `seccomp_unotify(2)`.
    #[test]
    fn a_notified_call_answered_by_the_listener_returns_what_it_wrote() {
        use std::os::unix::fs::FileExt as _;

        static LISTENER: OnceLock<OwnedFd> = OnceLock::new();
        let watched = std::thread::spawn(|| {
            crate::thread::set_no_new_privs(true).expect("set");
            let listener = seccomp_set_mode_filter_listener(&answering("uname", Action::Notify))
                .expect("installed");
            let _ = LISTENER.set(listener);
            crate::system::nodename()
        });
        let deadline =
            std::time::Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
        let listener = loop {
            if let Some(listener) = LISTENER.get() {
                break listener;
            }
            assert!(
                !watched.is_finished() && std::time::Instant::now() < deadline,
                "the watched thread installed no listener"
            );
            std::thread::yield_now();
        };
        let notification = seccomp_notify_receive(listener).expect("received");
        let uname: SystemCall = "uname".parse().expect("known");
        assert_eq!(
            notification.number,
            i32::try_from(uname.number()).expect("small")
        );
        let memory = std::fs::OpenOptions::new()
            .write(true)
            .open(format!("/proc/{}/mem", notification.pid))
            .expect("the thread's memory");
        assert_eq!(seccomp_notify_id_valid(listener, notification.id), Ok(()));
        // `struct utsname`: six fields of 65 bytes, the node name second.
        let mut structure = [0u8; 6 * 65];
        structure[65..65 + 7].copy_from_slice(b"written");
        memory
            .write_all_at(&structure, notification.arguments[0])
            .expect("written");
        assert_eq!(seccomp_notify_answer(listener, notification.id, 0), Ok(()));
        let read = watched.join().expect("the thread ended");
        assert_eq!(read.as_deref(), Ok(&b"written"[..]));
        assert_eq!(
            seccomp_notify_id_valid(listener, notification.id),
            Err(Errno::NOENT)
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A helper's list of the system calls it may make once it is confined,
//! and the seccomp filter made of it (decision 0139).
//!
//! The list is a text file of the helper's, compiled into it, one call per
//! line by the name its manual page gives it:
//!
//! ```text
//! # Lines that begin with `#` say what the list is; blank lines are none.
//! read
//! write
//! mremap  # glibc's realloc of a block above its mapping threshold
//! ```
//!
//! A call with a reason after it is the list's margin: allowed though the
//! helper's trace need not show it, and the reason says why it is there. A
//! call without one is the trace's, and a trace that no longer shows it
//! makes the list stale. The filter made of it is the kernel's to run
//! before every call: a call of another architecture or of x32's ABI ends
//! the process, so does any call not on the list, and a call on it runs.
//! `restart_syscall` runs in every filter, listed or not: the kernel
//! itself makes a helper call it to go on with a wait it was in -- a
//! `poll`, a `futex` or a sleep with a timeout -- after the helper was
//! stopped and continued or its cgroup frozen and thawed, as a session
//! being suspended does. No trace shows it until that happens, so no list
//! made from one would hold it.
//!
//! A list may hold `clone`, for a helper that works on threads of its own:
//! the filter lets it run only as the C library makes a thread, in the
//! process's memory and namespaces -- never a process, never a namespace
//! -- and answers `clone3`, whose flags no filter can read, as a call the
//! kernel does not have, so that the C library falls back to `clone`
//! (decision 0139, as amended for the decode helper by decision 0247).
//!
//! A list may hold `fcntl`, for the standard library's check that a
//! descriptor it closes is open: the filter lets it run only with the
//! command that reads a descriptor's own flags, `F_GETFD`, and ends the
//! process at any other -- a lock or a lease on a file it was handed, its
//! status flags changed, a descriptor copied, seals or pipe sizes set
//! (decision 0247, as amended 2026-12-23). The kernel takes the command as
//! an `unsigned int`, so the low half of the second argument is all of it.
//! Its answer for any other call depends on nothing but the call's number,
//! so the kernel decides each allowed call once and caches it.

use std::collections::BTreeSet;
use std::fmt;

use atomos_syscall::seccomp::{
    AUDIT_ARCH_X86_64, Action, Instruction, SystemCall, Unknown, X32_SYSTEM_CALL_BIT,
};

/// A list that does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A name no system call has.
    #[error("line {line} names no system call")]
    Unknown {
        /// The line, from 1.
        line: usize,
        /// The name.
        #[source]
        source: Unknown,
    },
    /// A call listed twice.
    #[error("line {line} lists {call} again")]
    Twice {
        /// The line of the second, from 1.
        line: usize,
        /// The call.
        call: SystemCall,
    },
    /// A call followed by something that is no reason.
    #[error("line {line} holds more than a call and its reason: a reason begins with `#`")]
    Malformed {
        /// The line, from 1.
        line: usize,
    },
    /// A call with a `#` and nothing after it.
    #[error("line {line} gives {call} a reason with no words in it")]
    Reasonless {
        /// The line, from 1.
        line: usize,
        /// The call.
        call: SystemCall,
    },
    /// A call no helper's list may hold ([`REFUSED`]).
    #[error("line {line} lists {call}, which no helper may make: {why}")]
    Refused {
        /// The line, from 1.
        line: usize,
        /// The call.
        call: SystemCall,
        /// Why no helper may make it.
        why: &'static str,
    },
}

/// The calls no helper's list holds, whatever its trace shows, each with
/// why: the project-wide rule over every list (decision 0139). A helper
/// reads, decodes and answers; each of these reaches past what it was
/// handed -- past the filter itself, into another process, into the
/// kernel's shared state -- or is the kernel surface most of its exploits
/// have gone through. A list that names one does not read, so a trace that
/// shows one fails the helper's tests rather than allowing it; and a list
/// made in code that names one is refused where its filter would be
/// installed (`layers::restrict_system_calls`).
pub const REFUSED: &[(&str, &str)] = &[
    (
        "add_key",
        "it writes the kernel's keyrings, shared beyond the helper",
    ),
    ("bpf", "it loads programs into the kernel"),
    ("chroot", "it changes the view of the file system"),
    (
        "clone3",
        "it makes a process or a thread, its flags -- namespaces among them -- where no filter reads them; a list that holds `clone` has it answered as unsupported, and the C library falls back to `clone`",
    ),
    (
        "execve",
        "it runs another program, which the helper's list was not made for",
    ),
    (
        "execveat",
        "it runs another program, which the helper's list was not made for",
    ),
    ("finit_module", "it loads code into the kernel"),
    ("fsconfig", "it makes a mount"),
    ("fsmount", "it makes a mount"),
    ("fsopen", "it makes a mount"),
    ("fspick", "it makes a mount"),
    ("init_module", "it loads code into the kernel"),
    (
        "io_uring_enter",
        "io_uring's operations run past the seccomp filter",
    ),
    (
        "io_uring_register",
        "io_uring's operations run past the seccomp filter",
    ),
    (
        "io_uring_setup",
        "io_uring's operations run past the seccomp filter",
    ),
    (
        "kcmp",
        "it compares another process's kernel objects with its own",
    ),
    ("kexec_file_load", "it replaces the running kernel"),
    ("kexec_load", "it replaces the running kernel"),
    (
        "keyctl",
        "it reads and writes the kernel's keyrings, shared beyond the helper",
    ),
    (
        "migrate_pages",
        "it moves another process's memory between nodes",
    ),
    (
        "modify_ldt",
        "it changes the process's table of segments, a known way into the kernel",
    ),
    ("mount", "it makes a mount"),
    ("mount_setattr", "it changes a mount"),
    ("move_mount", "it moves a mount"),
    (
        "move_pages",
        "it moves another process's memory between nodes",
    ),
    (
        "name_to_handle_at",
        "a file's handle opens it past every path check",
    ),
    (
        "open_by_handle_at",
        "a file's handle opens it past every path check",
    ),
    ("open_tree", "it copies a mount"),
    (
        "perf_event_open",
        "it reaches the kernel's performance counters, a known way into the kernel",
    ),
    (
        "personality",
        "it changes how the kernel runs the process, executable data among it",
    ),
    ("pidfd_getfd", "it takes another process's descriptor"),
    ("pivot_root", "it changes the view of the file system"),
    (
        "process_madvise",
        "it advises the kernel on another process's memory",
    ),
    ("process_vm_readv", "it reads another process's memory"),
    ("process_vm_writev", "it writes another process's memory"),
    ("ptrace", "it traces another process"),
    (
        "request_key",
        "it reads the kernel's keyrings, shared beyond the helper",
    ),
    ("setns", "it enters another namespace"),
    ("umount2", "it takes a mount away"),
    (
        "unshare",
        "it makes namespaces, a known way into the kernel",
    ),
    (
        "userfaultfd",
        "it lets the process time the kernel's faults, a known way into the kernel",
    ),
];

/// Why no helper may make `call`, where it is one of [`REFUSED`].
fn why_refused(call: SystemCall) -> Option<&'static str> {
    REFUSED
        .iter()
        .find(|&&(name, _)| name == call.word())
        .map(|&(_, why)| why)
}

/// One call of a list.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Entry {
    /// The call.
    pub call: SystemCall,
    /// Why it is there, where the trace need not show it: the margin.
    pub reason: Option<String>,
}

/// A helper's list of the system calls it may make, each once, in the
/// order of their names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AllowList {
    entries: Vec<Entry>,
}

/// What a trace says of a list: the calls it showed that the list does not
/// hold, and the calls of the list that are no margin and that it did not
/// show.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Comparison {
    /// Made, and not on the list: the helper would end on them.
    pub new: BTreeSet<SystemCall>,
    /// On the list without a reason, and not made: the list allows more
    /// than the helper needs.
    pub unused: BTreeSet<SystemCall>,
}

impl Comparison {
    /// Whether the list is the trace's, its margin aside.
    #[must_use]
    pub fn agrees(&self) -> bool {
        self.new.is_empty() && self.unused.is_empty()
    }
}

/// `restart_syscall`'s number on x86-64, which every filter lets run (the
/// module's documentation says why).
const RESTART_SYSCALL: u32 = 219;

/// `clone`'s number on x86-64.
const CLONE: u32 = 56;

/// `clone3`'s number on x86-64.
const CLONE3: u32 = 435;

/// `fcntl`'s number on x86-64.
const FCNTL: u32 = 72;

/// `fcntl`'s command that reads a descriptor's own flags, `F_GETFD`: the
/// one it runs with on a list (the module's documentation says why).
const F_GETFD: u32 = 1;

/// The flags of a thread as the C library makes one (glibc's
/// `create_thread`): `CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
/// CLONE_THREAD | CLONE_SYSVSEM`, the thread sharing the process's memory,
/// files and signals, in its namespaces, with no signal at its end.
const THREAD: u32 = 0x0005_0f00;

/// The flags a thread's `clone` carries besides, which say where its
/// thread-local storage lies and where its ID is written and cleared:
/// `CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID`.
const THREAD_ADDRESSES: u32 = 0x0038_0000;

/// Whether a call a trace shows belongs on a list: every one but
/// `restart_syscall`, which every filter lets run already.
fn listable(call: SystemCall) -> bool {
    call.number() != RESTART_SYSCALL
}

/// The first lines a list is written with.
const HEADING: &str = "# The system calls this helper makes once it is confined, @generated from its trace (decision 0139).\n# A call with a reason after it is the margin, allowed though the trace need not show it.\n";

impl AllowList {
    /// The list of `entries`, each call once: where one is given twice, the
    /// later is kept.
    #[must_use]
    pub fn of(entries: impl IntoIterator<Item = Entry>) -> Self {
        let mut entries: Vec<Entry> = entries.into_iter().collect();
        entries.reverse();
        entries.sort_by(|one, other| one.call.word().cmp(other.call.word()));
        entries.dedup_by_key(|entry| entry.call);
        Self { entries }
    }

    /// A list as its file says it.
    ///
    /// # Errors
    ///
    /// The first line that does not read: a name no call has, a call
    /// listed twice, more than a call and a reason, a reason with no words,
    /// a call of [`REFUSED`].
    pub fn read(text: &str) -> Result<Self, Error> {
        let mut entries: Vec<Entry> = Vec::new();
        for (line, said) in (1..).zip(text.lines()) {
            let said = said.trim();
            if said.is_empty() || said.starts_with('#') {
                continue;
            }
            let (name, reason) = match said.split_once('#') {
                Some((name, reason)) => (name.trim_end(), Some(reason.trim())),
                None => (said, None),
            };
            if name.contains(char::is_whitespace) {
                return Err(Error::Malformed { line });
            }
            let call: SystemCall = name
                .parse()
                .map_err(|source| Error::Unknown { line, source })?;
            if entries.iter().any(|entry| entry.call == call) {
                return Err(Error::Twice { line, call });
            }
            if let Some(why) = why_refused(call) {
                return Err(Error::Refused { line, call, why });
            }
            if reason.is_some_and(str::is_empty) {
                return Err(Error::Reasonless { line, call });
            }
            entries.push(Entry {
                call,
                reason: reason.map(str::to_owned),
            });
        }
        Ok(Self::of(entries))
    }

    /// The first call of the list no helper may make ([`REFUSED`]), with
    /// why: none, for a list that was read.
    #[must_use]
    pub fn refused(&self) -> Option<(SystemCall, &'static str)> {
        self.entries
            .iter()
            .find_map(|entry| why_refused(entry.call).map(|why| (entry.call, why)))
    }

    /// Its entries, in the order of their names.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The filter of the list: a call of another architecture or of x32's
    /// ABI ends the process, a call on the list runs, and any other ends
    /// the process. `clone` on the list runs only as the C library makes a
    /// thread -- its flags a thread's, nothing more, and none in its high
    /// word -- and any other `clone`, a process's or one in namespaces of
    /// its own, ends the process; `clone3`, whose flags lie in memory no
    /// filter reads, is answered as unsupported, so that the C library
    /// makes its thread by `clone`. `fcntl` on the list runs only with
    /// `F_GETFD` as its command, and with any other ends the process.
    #[must_use]
    pub fn filter(&self) -> Vec<Instruction> {
        let mut numbers: Vec<u32> = self
            .entries
            .iter()
            .map(|entry| entry.call.number())
            .collect();
        numbers.sort_unstable();
        let threads = numbers.contains(&CLONE);
        let flags_read = numbers.contains(&FCNTL);
        numbers.retain(|&number| number != CLONE && number != FCNTL);
        let mut program = vec![
            Instruction::load_architecture(),
            Instruction::jump_if_equal(AUDIT_ARCH_X86_64, 1, 0),
            Instruction::give(Action::KillProcess),
            Instruction::load_system_call(),
            Instruction::jump_if_at_least(X32_SYSTEM_CALL_BIT, 0, 1),
            Instruction::give(Action::KillProcess),
            Instruction::jump_if_equal(RESTART_SYSCALL, 0, 1),
            Instruction::give(Action::Allow),
        ];
        if threads {
            program.extend([
                Instruction::jump_if_equal(CLONE3, 0, 1),
                Instruction::give(Action::Unsupported),
                Instruction::jump_if_equal(CLONE, 0, 7),
                Instruction::load_first_argument_high(),
                Instruction::jump_if_equal(0, 0, 4),
                Instruction::load_first_argument_low(),
                Instruction::and(!THREAD_ADDRESSES),
                Instruction::jump_if_equal(THREAD, 0, 1),
                Instruction::give(Action::Allow),
                Instruction::give(Action::KillProcess),
            ]);
        }
        if flags_read {
            program.extend([
                Instruction::jump_if_equal(FCNTL, 0, 4),
                Instruction::load_second_argument_low(),
                Instruction::jump_if_equal(F_GETFD, 0, 1),
                Instruction::give(Action::Allow),
                Instruction::give(Action::KillProcess),
            ]);
        }
        for number in numbers {
            program.push(Instruction::jump_if_equal(number, 0, 1));
            program.push(Instruction::give(Action::Allow));
        }
        program.push(Instruction::give(Action::KillProcess));
        program
    }

    /// What `trace` -- the calls a helper made once it was confined, in any
    /// order and as often as it made them -- says of the list.
    #[must_use]
    pub fn compared(&self, trace: &[SystemCall]) -> Comparison {
        let made: BTreeSet<SystemCall> = trace
            .iter()
            .copied()
            .filter(|&call| listable(call))
            .collect();
        let listed: BTreeSet<SystemCall> = self.entries.iter().map(|entry| entry.call).collect();
        let traced: BTreeSet<SystemCall> = self
            .entries
            .iter()
            .filter(|entry| entry.reason.is_none())
            .map(|entry| entry.call)
            .collect();
        Comparison {
            new: made.difference(&listed).copied().collect(),
            unused: traced.difference(&made).copied().collect(),
        }
    }

    /// The list made again from `trace`: every call it shows, and the
    /// margin kept with its reasons.
    #[must_use]
    pub fn regenerated(&self, trace: &[SystemCall]) -> Self {
        let margin = self
            .entries
            .iter()
            .filter(|entry| entry.reason.is_some())
            .cloned();
        let traced = trace
            .iter()
            .copied()
            .filter(|&call| listable(call))
            .map(|call| Entry { call, reason: None });
        Self::of(traced.chain(margin))
    }
}

/// The list as its file says it, which [`AllowList::read`] reads back.
impl fmt::Display for AllowList {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(HEADING)?;
        for entry in &self.entries {
            match &entry.reason {
                Some(reason) => writeln!(formatter, "{}  # {reason}", entry.call)?,
                None => writeln!(formatter, "{}", entry.call)?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall::seccomp::SystemCall;
    use proptest::prelude::{any, prop, proptest};

    use super::{AllowList, Comparison, Entry, Error};

    /// The call of a name the kernel knows.
    fn call(name: &str) -> SystemCall {
        name.parse().expect("a call the kernel knows")
    }

    #[test]
    fn a_list_reads_its_calls_and_its_margin_and_is_written_back_the_same() {
        let text = "# heading\n\nwrite\nread\n  mremap   #  realloc grows it \n";
        let list = AllowList::read(text).expect("a list");
        assert_eq!(
            list.entries(),
            [
                Entry {
                    call: call("mremap"),
                    reason: Some("realloc grows it".to_owned())
                },
                Entry {
                    call: call("read"),
                    reason: None
                },
                Entry {
                    call: call("write"),
                    reason: None
                },
            ]
        );
        let written = list.to_string();
        assert!(written.starts_with("# The system calls this helper makes"));
        assert!(written.ends_with("mremap  # realloc grows it\nread\nwrite\n"));
        assert_eq!(AllowList::read(&written), Ok(list));
    }

    #[test]
    fn a_line_that_is_no_call_and_reason_is_refused_with_its_number() {
        assert_eq!(
            AllowList::read("read\nopne\n").map_err(|error| error.to_string()),
            Err("line 2 names no system call".to_owned())
        );
        assert!(matches!(
            AllowList::read("read\nopne\n"),
            Err(Error::Unknown { line: 2, .. })
        ));
        assert_eq!(
            AllowList::read("read\nwrite\nread # again\n"),
            Err(Error::Twice {
                line: 3,
                call: call("read")
            })
        );
        assert_eq!(
            AllowList::read("read write\n"),
            Err(Error::Malformed { line: 1 })
        );
        assert_eq!(
            AllowList::read("read\nwrite #\n"),
            Err(Error::Reasonless {
                line: 2,
                call: call("write")
            })
        );
        for error in [
            Error::Twice {
                line: 3,
                call: call("read"),
            },
            Error::Malformed { line: 1 },
            Error::Reasonless {
                line: 2,
                call: call("write"),
            },
        ] {
            let said = atomos_error::said(&error);
            assert!(said.starts_with("line "), "{said}");
        }
        assert_eq!(AllowList::read(""), Ok(AllowList::of([])));
    }

    #[test]
    fn a_call_no_helper_may_make_is_refused_on_every_list_with_why() {
        assert_eq!(
            AllowList::read(
                "read
io_uring_setup  # a faster read
"
            ),
            Err(Error::Refused {
                line: 2,
                call: call("io_uring_setup"),
                why: "io_uring's operations run past the seccomp filter",
            })
        );
        assert_eq!(
            Error::Refused {
                line: 4,
                call: call("ptrace"),
                why: "it traces another process",
            }
            .to_string(),
            "line 4 lists ptrace, which no helper may make: it traces another process"
        );
        // Each a call Linux names, once, in the order of the names.
        for pair in super::REFUSED.windows(2) {
            assert!(pair[0].0 < pair[1].0, "{pair:?}");
        }
        for &(name, why) in super::REFUSED {
            let refused = call(name);
            assert_eq!(super::why_refused(refused), Some(why));
            assert!(matches!(
                AllowList::read(name),
                Err(Error::Refused { line: 1, .. })
            ));
        }
        assert_eq!(super::why_refused(call("read")), None);
    }

    #[test]
    fn a_trace_finds_the_calls_the_list_lacks_and_those_it_need_not_hold() {
        let list = AllowList::read("read\nwrite\nfutex # margin\nclose\n").expect("a list");
        let trace = [call("read"), call("read"), call("openat"), call("write")];
        let comparison = list.compared(&trace);
        assert_eq!(
            comparison.new.into_iter().collect::<Vec<_>>(),
            [call("openat")]
        );
        assert_eq!(
            comparison.unused.into_iter().collect::<Vec<_>>(),
            [call("close")]
        );
        assert!(!list.compared(&trace).agrees());
        let again = list.regenerated(&trace);
        assert_eq!(
            again.to_string().lines().skip(2).collect::<Vec<_>>(),
            ["futex  # margin", "openat", "read", "write"]
        );
        assert!(again.compared(&trace).agrees());
        assert_eq!(again.compared(&trace), Comparison::default());
    }

    #[test]
    fn every_filter_lets_the_kernel_s_restart_of_a_wait_run() {
        let restart: SystemCall = "restart_syscall".parse().expect("known");
        assert_eq!(restart.number(), super::RESTART_SYSCALL);
        assert!(AllowList::of([]).filter().contains(
            &atomos_syscall::seccomp::Instruction::jump_if_equal(super::RESTART_SYSCALL, 0, 1)
        ));
        // A trace that shows it asks nothing of the list.
        let read: SystemCall = "read".parse().expect("known");
        let list = AllowList::read("read\n").expect("a list");
        assert!(list.compared(&[read, restart]).agrees());
        assert_eq!(list.regenerated(&[restart, read]), list);
    }

    #[test]
    fn the_filter_ends_any_other_architecture_x32_and_every_call_not_listed() {
        use atomos_syscall::seccomp::{
            AUDIT_ARCH_X86_64, Action, Instruction, X32_SYSTEM_CALL_BIT,
        };
        let list = AllowList::read("write\nread\n").expect("a list");
        assert_eq!(
            list.filter(),
            [
                Instruction::load_architecture(),
                Instruction::jump_if_equal(AUDIT_ARCH_X86_64, 1, 0),
                Instruction::give(Action::KillProcess),
                Instruction::load_system_call(),
                Instruction::jump_if_at_least(X32_SYSTEM_CALL_BIT, 0, 1),
                Instruction::give(Action::KillProcess),
                Instruction::jump_if_equal(219, 0, 1),
                Instruction::give(Action::Allow),
                Instruction::jump_if_equal(0, 0, 1),
                Instruction::give(Action::Allow),
                Instruction::jump_if_equal(1, 0, 1),
                Instruction::give(Action::Allow),
                Instruction::give(Action::KillProcess),
            ]
        );
    }

    #[test]
    fn a_list_with_clone_lets_only_a_thread_s_clone_run_and_answers_clone3_unsupported() {
        use atomos_syscall::seccomp::{
            AUDIT_ARCH_X86_64, Action, Instruction, X32_SYSTEM_CALL_BIT,
        };
        // The numbers are x86-64's, and the flags glibc's `create_thread`.
        assert_eq!(call("clone").number(), super::CLONE);
        assert_eq!(call("clone3").number(), super::CLONE3);
        assert!(super::why_refused(call("clone3")).is_some());
        assert_eq!(super::why_refused(call("clone")), None);
        let (vm, fs, files, sighand, thread, sysvsem) =
            (0x100, 0x200, 0x400, 0x800, 0x1_0000, 0x4_0000);
        assert_eq!(super::THREAD, vm | fs | files | sighand | thread | sysvsem);
        let (settls, parent_settid, child_cleartid) = (0x8_0000, 0x10_0000, 0x20_0000);
        assert_eq!(
            super::THREAD_ADDRESSES,
            settls | parent_settid | child_cleartid
        );
        let list = AllowList::read("write\nclone\n").expect("a list");
        assert_eq!(
            list.filter(),
            [
                Instruction::load_architecture(),
                Instruction::jump_if_equal(AUDIT_ARCH_X86_64, 1, 0),
                Instruction::give(Action::KillProcess),
                Instruction::load_system_call(),
                Instruction::jump_if_at_least(X32_SYSTEM_CALL_BIT, 0, 1),
                Instruction::give(Action::KillProcess),
                Instruction::jump_if_equal(219, 0, 1),
                Instruction::give(Action::Allow),
                // clone3 is answered unsupported.
                Instruction::jump_if_equal(435, 0, 1),
                Instruction::give(Action::Unsupported),
                // clone runs with a thread's flags, and only with them.
                Instruction::jump_if_equal(56, 0, 7),
                Instruction::load_first_argument_high(),
                Instruction::jump_if_equal(0, 0, 4),
                Instruction::load_first_argument_low(),
                Instruction::and(!0x0038_0000),
                Instruction::jump_if_equal(0x0005_0f00, 0, 1),
                Instruction::give(Action::Allow),
                Instruction::give(Action::KillProcess),
                // The rest of the list, clone not in it again.
                Instruction::jump_if_equal(1, 0, 1),
                Instruction::give(Action::Allow),
                Instruction::give(Action::KillProcess),
            ]
        );
    }

    #[test]
    fn a_list_with_fcntl_lets_it_run_only_to_read_a_descriptors_flags() {
        use atomos_syscall::seccomp::{
            AUDIT_ARCH_X86_64, Action, Instruction, X32_SYSTEM_CALL_BIT,
        };
        assert_eq!(call("fcntl").number(), super::FCNTL);
        assert_eq!(super::why_refused(call("fcntl")), None);
        let list = AllowList::read("write\nfcntl  # a reason\nclone\nread\n").expect("a list");
        assert_eq!(
            list.filter(),
            [
                Instruction::load_architecture(),
                Instruction::jump_if_equal(AUDIT_ARCH_X86_64, 1, 0),
                Instruction::give(Action::KillProcess),
                Instruction::load_system_call(),
                Instruction::jump_if_at_least(X32_SYSTEM_CALL_BIT, 0, 1),
                Instruction::give(Action::KillProcess),
                Instruction::jump_if_equal(219, 0, 1),
                Instruction::give(Action::Allow),
                Instruction::jump_if_equal(435, 0, 1),
                Instruction::give(Action::Unsupported),
                Instruction::jump_if_equal(56, 0, 7),
                Instruction::load_first_argument_high(),
                Instruction::jump_if_equal(0, 0, 4),
                Instruction::load_first_argument_low(),
                Instruction::and(!0x0038_0000),
                Instruction::jump_if_equal(0x0005_0f00, 0, 1),
                Instruction::give(Action::Allow),
                Instruction::give(Action::KillProcess),
                // fcntl runs with F_GETFD, 1, and with no other command.
                Instruction::jump_if_equal(72, 0, 4),
                Instruction::load_second_argument_low(),
                Instruction::jump_if_equal(1, 0, 1),
                Instruction::give(Action::Allow),
                Instruction::give(Action::KillProcess),
                // The rest of the list, fcntl not in it again.
                Instruction::jump_if_equal(0, 0, 1),
                Instruction::give(Action::Allow),
                Instruction::jump_if_equal(1, 0, 1),
                Instruction::give(Action::Allow),
                Instruction::give(Action::KillProcess),
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_written_list_reads_back_as_itself(
            picked in prop::collection::vec((0..375_usize, any::<bool>()), 0..40),
        ) {
            let entries = picked.into_iter().filter_map(|(index, margin)| {
                let number = u32::try_from(index).ok()?;
                let call = SystemCall::from_number(number)?;
                // A list that holds a refused call does not read.
                super::why_refused(call).is_none().then(|| {
                    Entry { call, reason: margin.then(|| format!("reason {index}")) }
                })
            });
            let list = AllowList::of(entries);
            proptest::prop_assert_eq!(AllowList::read(&list.to_string()), Ok(list));
        }
    }
}

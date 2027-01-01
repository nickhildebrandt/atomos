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
//! **No memory a program can run** (REQ-PERM-293; decision 0139 as amended
//! 2026-12-30). A list may hold the calls that give memory a protection
//! ([`PROTECTING`]): `mmap`, `mprotect` and `pkey_mprotect`, whose third
//! argument is the protection, and `shmat`, whose third holds its flags.
//! The filter itself lets each run only with a word that makes nothing
//! runnable -- [`PROTECTIONS`], and for `shmat` none of its flags but
//! `SHM_RDONLY` -- and ends the process at any other, so that a program
//! taken over by what it reads maps no page it can run: not one written
//! and then made runnable, nor a file it holds mapped to be run as it is.
//! A program may not restrict these calls itself, as it may not `clone`.
//!
//! Its answer for any other call depends on nothing but the call's number,
//! so the kernel decides each allowed call once and caches it.
//!
//! **A call restricted by its arguments** (roadmap M21.6). A program may
//! narrow a call of its list further, in its code, never in the list's
//! file: a [`Restriction`] names the call and, for some of its arguments,
//! the values each may have, and the call runs only where every one of
//! those arguments has one of its values; any other making of it ends the
//! process as an unlisted call does. A link's engine of the Network Manager
//! keys its calls so -- `sendmsg` and `write` by the descriptor they are
//! made on, their first argument, and `fcntl` by its command, its second
//! --, so that the packet sockets handed to it are only read from. A
//! restriction reads a 64-bit argument whole, both its halves.
//!
//! **A call whose meaning lies in a command** -- `fcntl`, `ioctl`,
//! `prctl`, `socket` ([`COMMANDED`]) -- is as wide as its widest command,
//! so a list that holds one says, in its program's code, how it is
//! restricted ([`AllowList::restricted`]) or, with why, that it is not
//! ([`AllowList::unrestricted`]). A list that says neither is refused where
//! its filter would be installed, as a list with a call no helper may make
//! is: a restriction lost on the way ends the program at its start, in
//! every test that starts it confined, and never opens every command.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_syscall::memory::{Protection, SHM_RDONLY};
use atomos_syscall::seccomp::{
    AUDIT_ARCH_X86_64, Action, Argument, Half, Instruction, SystemCall, Unknown,
    X32_SYSTEM_CALL_BIT,
};

atomos_error::error! {
    /// A list that does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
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

/// The calls whose meaning lies in a command among their arguments, each
/// with what its commands reach: a list that holds one says in its
/// program's code how it is restricted ([`AllowList::restricted`]) or, with
/// why, that it is not ([`AllowList::unrestricted`]). A list that says
/// neither is refused where its filter would be installed
/// (`layers::restrict_system_calls`), so that a restriction lost on the way
/// ends the program at its start, in every test that starts it confined,
/// rather than opening every command (2026-12-25: the broker's `fcntl`).
pub const COMMANDED: &[(&str, &str)] = &[
    (
        "fcntl",
        "its commands lock and lease files, copy descriptors, read and set their status flags, seal memory and size pipes",
    ),
    (
        "ioctl",
        "its requests reach whatever the descriptor's driver answers",
    ),
    (
        "prctl",
        "its options change the process's own security: its privileges, its dumpability, its filters and its capabilities' bounds",
    ),
    (
        "socket",
        "its domain and type make any kind of socket, netlink and raw ones among them",
    ),
];

/// Whether `call` is one of [`COMMANDED`].
fn commanded(call: SystemCall) -> bool {
    COMMANDED.iter().any(|&(name, _)| name == call.word())
}

/// The calls that give memory a protection, each with what its third
/// argument says: the filter of every list that holds one lets it run only
/// where that argument makes nothing runnable ([`held`]), and no program
/// restricts one itself (REQ-PERM-293). `mremap` gives none -- a mapping it
/// moves or grows keeps its own --, nor does `brk`, whose heap is never
/// runnable, nor `remap_file_pages`, whose protection must be nought and
/// is the mapping's own.
pub const PROTECTING: &[(&str, &str)] = &[
    (
        "mmap",
        "the protection of the mapping it makes, of a file it holds or of new memory",
    ),
    ("mprotect", "the protection it gives a mapping"),
    (
        "pkey_mprotect",
        "the protection it gives a mapping, beside a key of the processor's protection",
    ),
    (
        "shmat",
        "the flags it attaches System V shared memory with, runnable with `SHM_EXEC`",
    ),
];

/// The protections a confined program's memory may be given by `mmap`,
/// `mprotect` and `pkey_mprotect`, none of them runnable: none
/// (`PROT_NONE`), the C library's reservation of a heap or a thread's stack
/// and their guard pages; read and written (`PROT_READ | PROT_WRITE`), the
/// allocator's memory and the threads' stacks. They are what every
/// confined program's trace showed, in a build with debug assertions and as
/// it ships (measured 2026-12-30 on Linux 6.12 and glibc 2.41; decision
/// 0139 as amended that day): no program maps a file once confined, so
/// read alone (`PROT_READ`) is none of them, and ends the process as an
/// unlisted call does.
pub const PROTECTIONS: [Protection; 2] = [
    Protection::empty(),
    Protection::READ.union(Protection::WRITE),
];

/// The condition every filter holds `call` to, where it is one of
/// [`PROTECTING`]: its third argument one of [`PROTECTIONS`] -- for
/// `shmat`, no flag or `SHM_RDONLY` alone --, read whole, so that a word
/// with `PROT_EXEC` or `SHM_EXEC`, or with any bit no value here holds,
/// ends the process.
#[must_use]
pub fn held(call: SystemCall) -> Option<Condition> {
    let values = match call.word() {
        "mmap" | "mprotect" | "pkey_mprotect" => PROTECTIONS
            .iter()
            .map(|protection| u64::from(protection.bits()))
            .collect(),
        "shmat" => [0, u64::from(SHM_RDONLY.unsigned_abs())].into(),
        _ => return None,
    };
    Some(Condition {
        argument: Argument::Third,
        values,
    })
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
/// order of their names, and the arguments some of them are restricted to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AllowList {
    entries: Vec<Entry>,
    restrictions: BTreeMap<SystemCall, Vec<Condition>>,
    /// The calls of [`COMMANDED`] its program lets run with any command,
    /// each with why.
    unrestricted: BTreeMap<SystemCall, &'static str>,
    /// Why its program's list was not made, where it was not
    /// ([`AllowList::made`]): such a list holds no call.
    unmade: Option<String>,
    /// Whether it is the list of the run a list is traced from
    /// ([`AllowList::traced_run`]), whose filter holds no call of
    /// [`PROTECTING`]: the trace sees every protection its helper gives,
    /// and refuses one the helper's own filter would not let run
    /// (`trace::Trace::after_confinement`).
    traced: bool,
}

/// One argument of a call held to a set of values.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Condition {
    /// The argument.
    pub argument: Argument,
    /// The values it may have, each read as the kernel hands the argument
    /// to the filter: 64 bits wide.
    pub values: BTreeSet<u64>,
}

/// A call of the list that runs only where every one of its conditions
/// holds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Restriction {
    /// The call.
    pub call: SystemCall,
    /// What its arguments must be: each argument once.
    pub conditions: Vec<Condition>,
}

impl Restriction {
    /// `fcntl` run only with `F_GETFD`, the command that reads a
    /// descriptor's own flags -- the standard library's check that a
    /// descriptor it closes is open --, so that a lock or a lease on a file
    /// the program was handed, its status flags read or changed, a
    /// descriptor copied, seals or pipe sizes set end the program (decisions
    /// 0139 and 0247, as amended 2026-12-23). Each program whose list holds
    /// `fcntl` for that check lays it in its own code
    /// ([`AllowList::restricted`]); none where `fcntl` has no name here.
    #[must_use]
    pub fn descriptor_flags_read() -> Option<Self> {
        let fcntl = "fcntl".parse::<SystemCall>().ok()?;
        Some(Self {
            call: fcntl,
            conditions: vec![Condition {
                argument: Argument::Second,
                values: [u64::from(atomos_syscall::io::F_GETFD.unsigned_abs())].into(),
            }],
        })
    }
}

atomos_error::error! {
    /// Why restrictions were not laid on a list.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Restricted {
        /// A restriction of a call the list does not hold, which would allow
        /// what the list does not.
        #[error("{0} is restricted, and the list does not hold it")]
        Unlisted(SystemCall),
        /// A call restricted twice, or both restricted and said unrestricted.
        #[error("{0} is restricted twice")]
        Twice(SystemCall),
        /// A call said unrestricted that is no call of [`COMMANDED`], which
        /// runs whatever its arguments without saying so.
        #[error("{0} is said unrestricted, and its meaning lies in no command")]
        Uncommanded(SystemCall),
        /// A call said unrestricted with no reason.
        #[error("{0} is said unrestricted with no reason")]
        Unreasoned(SystemCall),
        /// A restriction with no condition, or a condition with no value: the
        /// first allows the call as the list does, the second never.
        #[error("{0} is restricted by a condition that holds always or never")]
        Empty(SystemCall),
        /// An argument held to values twice in one restriction.
        #[error("{call} holds its {argument:?} argument to values twice")]
        ArgumentTwice {
            /// The call.
            call: SystemCall,
            /// The argument.
            argument: Argument,
        },
        /// `clone`, which the list itself lets run only as a thread is made.
        #[error("clone is restricted by the list itself, to a thread's flags")]
        Clone,
        /// A call of [`PROTECTING`], which the list itself lets run only with
        /// a protection that makes nothing runnable.
        #[error("{0} is restricted by the list itself, to protections that make nothing runnable")]
        Protecting(SystemCall),
        /// `restart_syscall`, which every filter lets run before it reads a
        /// restriction.
        #[error("restart_syscall runs in every filter, before any restriction is read")]
        Always,
        /// A restriction whose instructions are more than a jump past them
        /// reaches, 255.
        #[error("{0}'s restriction holds more values than one filter's jump passes")]
        TooLong(SystemCall),
    }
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

/// The flags of a thread as the C library makes one (glibc's
/// `create_thread`): `CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
/// CLONE_THREAD | CLONE_SYSVSEM`, the thread sharing the process's memory,
/// files and signals, in its namespaces, with no signal at its end.
const THREAD: u32 = 0x0005_0f00;

/// The flags a thread's `clone` carries besides, which say where its
/// thread-local storage lies and where its ID is written and cleared:
/// `CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID`.
const THREAD_ADDRESSES: u32 = 0x0038_0000;

/// How many instructions a restriction of `conditions` takes:
/// [`restricted_program`]'s length.
fn restriction_length(conditions: &[Condition]) -> usize {
    conditions
        .iter()
        .map(|condition| 4 * condition.values.len() + 1)
        .sum::<usize>()
        + 1
}

/// The instructions of a restricted call, the call's number loaded before
/// them and matched: for each condition, each value's halves compared with
/// the argument's in turn -- the high first, the low only where it is
/// equal --, the next condition reached on the first value that matches
/// whole and the process ended where none does; the call allowed once all
/// hold. Each condition replaces what was loaded, so the block ends in an
/// answer and never falls through to the list's next call.
fn restricted_program(conditions: &[Condition]) -> Vec<Instruction> {
    let mut program = Vec::with_capacity(restriction_length(conditions));
    for condition in conditions {
        let count = condition.values.len();
        for (index, value) in condition.values.iter().enumerate() {
            // Within one condition's block of `4 * count + 1`: on a match,
            // past this value's and every later value's four and the end.
            let past = 4 * (count - index - 1) + 1;
            let (high, low) = halves(*value);
            program.extend([
                Instruction::load_argument(condition.argument, Half::High),
                Instruction::jump_if_equal(high, 0, 2),
                Instruction::load_argument(condition.argument, Half::Low),
                Instruction::jump_if_equal(low, u8::try_from(past).unwrap_or(u8::MAX), 0),
            ]);
        }
        program.push(Instruction::give(Action::KillProcess));
    }
    program.push(Instruction::give(Action::Allow));
    program
}

/// A 64-bit argument's high and low words.
fn halves(value: u64) -> (u32, u32) {
    let bytes = value.to_be_bytes();
    (
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
    )
}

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
        Self {
            entries,
            restrictions: BTreeMap::new(),
            unrestricted: BTreeMap::new(),
            unmade: None,
            traced: false,
        }
    }

    /// The list a program confines itself by: the one its file `text`
    /// says, with `restrictions` laid on it. Where the file does not read,
    /// a restriction names a call Linux 6.12 does not know, or one is
    /// refused, the list holds why and no call, and
    /// `layers::restrict_system_calls` refuses it: the program ends at its
    /// start with the reason, never confined by another list than its own
    /// and never by none.
    #[must_use]
    pub fn made(text: &str, restrictions: impl IntoIterator<Item = Option<Restriction>>) -> Self {
        let made = Self::read(text)
            .map_err(|error| atomos_error::said(&error))
            .and_then(|list| {
                let laid = restrictions
                    .into_iter()
                    .collect::<Option<Vec<Restriction>>>()
                    .ok_or_else(|| {
                        String::from("a restriction names a call Linux 6.12 does not know")
                    })?;
                list.restricted(laid)
                    .map_err(|error| atomos_error::said(&error))
            });
        made.unwrap_or_else(|why| Self {
            unmade: Some(why),
            ..Self::of([])
        })
    }

    /// Why its program's list was not made, where it was not
    /// ([`Self::made`]).
    #[must_use]
    pub fn unmade(&self) -> Option<&str> {
        self.unmade.as_deref()
    }

    /// The list of the run a helper's list is traced from: every call Linux
    /// 6.12 knows but those no helper may make ([`REFUSED`]), each of
    /// [`COMMANDED`] said unrestricted and each of [`PROTECTING`] not held
    /// to a protection, so that its filter ends the helper at no call, no
    /// command and no protection its own list could hold -- and the trace
    /// says, and refuses, a protection its own filter would not let run.
    #[must_use]
    pub fn traced_run() -> Self {
        let mut list = Self::of(
            (0..=u32::from(u16::MAX))
                .filter_map(SystemCall::from_number)
                .filter(|&call| why_refused(call).is_none())
                .map(|call| Entry { call, reason: None }),
        );
        for entry in &list.entries {
            if commanded(entry.call) {
                list.unrestricted.insert(
                    entry.call,
                    "the run a list is traced from, which sees every command its helper makes",
                );
            }
        }
        list.traced = true;
        list
    }

    /// The list with `restrictions` laid on its calls: each call it names
    /// runs from then on only where its conditions hold. They are the
    /// program's, laid in its code: the list's file never holds them, so a
    /// list read, written or made again from a trace holds none.
    ///
    /// # Errors
    ///
    /// [`Restricted`]: a call the list does not hold, one restricted
    /// twice, `clone` or a call of [`PROTECTING`], a condition that holds
    /// always or never, an argument held twice, or more values than a
    /// filter's jump passes.
    pub fn restricted(
        mut self,
        restrictions: impl IntoIterator<Item = Restriction>,
    ) -> Result<Self, Restricted> {
        for Restriction { call, conditions } in restrictions {
            if call.number() == CLONE {
                return Err(Restricted::Clone);
            }
            if held(call).is_some() {
                return Err(Restricted::Protecting(call));
            }
            if call.number() == RESTART_SYSCALL {
                return Err(Restricted::Always);
            }
            if !self.entries.iter().any(|entry| entry.call == call) {
                return Err(Restricted::Unlisted(call));
            }
            if conditions.is_empty() || conditions.iter().any(|held| held.values.is_empty()) {
                return Err(Restricted::Empty(call));
            }
            let mut arguments = BTreeSet::new();
            for condition in &conditions {
                if !arguments.insert(condition.argument) {
                    return Err(Restricted::ArgumentTwice {
                        call,
                        argument: condition.argument,
                    });
                }
            }
            if u8::try_from(restriction_length(&conditions)).is_err() {
                return Err(Restricted::TooLong(call));
            }
            if self.unrestricted.contains_key(&call)
                || self.restrictions.insert(call, conditions).is_some()
            {
                return Err(Restricted::Twice(call));
            }
        }
        Ok(self)
    }

    /// The list with `call`, one of [`COMMANDED`], let run with any command
    /// its program makes, for the reason `why`: said in the program's code,
    /// as a restriction is ([`Self::restricted`]).
    ///
    /// # Errors
    ///
    /// [`Restricted`]: a call the list does not hold, one that is no call
    /// of [`COMMANDED`], one already restricted or said unrestricted, or a
    /// reason with no words.
    pub fn unrestricted(mut self, call: SystemCall, why: &'static str) -> Result<Self, Restricted> {
        if !self.entries.iter().any(|entry| entry.call == call) {
            return Err(Restricted::Unlisted(call));
        }
        if !commanded(call) {
            return Err(Restricted::Uncommanded(call));
        }
        if why.trim().is_empty() {
            return Err(Restricted::Unreasoned(call));
        }
        if self.restrictions.contains_key(&call) || self.unrestricted.insert(call, why).is_some() {
            return Err(Restricted::Twice(call));
        }
        Ok(self)
    }

    /// The conditions `call` runs under, where it is restricted.
    #[must_use]
    pub fn restriction(&self, call: SystemCall) -> Option<&[Condition]> {
        self.restrictions.get(&call).map(Vec::as_slice)
    }

    /// The first call of the list of [`COMMANDED`] whose program said
    /// neither how it is restricted nor why it is not, with what its
    /// commands reach: none, for a list ready to be installed.
    #[must_use]
    pub fn unsaid(&self) -> Option<(SystemCall, &'static str)> {
        self.entries.iter().find_map(|entry| {
            let said = self.restrictions.contains_key(&entry.call)
                || self.unrestricted.contains_key(&entry.call);
            COMMANDED
                .iter()
                .find(|&&(name, _)| !said && name == entry.call.word())
                .map(|&(_, reaches)| (entry.call, reaches))
        })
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
    /// makes its thread by `clone`. A call of [`PROTECTING`] runs only with
    /// a protection that makes nothing runnable ([`held`]) -- but in the
    /// run a list is traced from ([`Self::traced_run`]), which sees each
    /// one --, and a restricted call only where each of its conditions
    /// holds; any other making of either ends the process.
    #[must_use]
    pub fn filter(&self) -> Vec<Instruction> {
        let mut calls: Vec<SystemCall> = self.entries.iter().map(|entry| entry.call).collect();
        calls.sort_unstable_by_key(|call| call.number());
        let threads = calls.iter().any(|call| call.number() == CLONE);
        calls.retain(|call| call.number() != CLONE);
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
                Instruction::load_argument(Argument::First, Half::High),
                Instruction::jump_if_equal(0, 0, 4),
                Instruction::load_argument(Argument::First, Half::Low),
                Instruction::and(!THREAD_ADDRESSES),
                Instruction::jump_if_equal(THREAD, 0, 1),
                Instruction::give(Action::Allow),
                Instruction::give(Action::KillProcess),
            ]);
        }
        for call in calls {
            let number = call.number();
            // `restricted` refuses a restriction of a call the filter holds
            // itself, so a call has the one or the other, or neither.
            let held = held(call).filter(|_| !self.traced);
            let conditions = self
                .restrictions
                .get(&call)
                .map(Vec::as_slice)
                .or(held.as_ref().map(std::slice::from_ref));
            match conditions {
                None => {
                    program.push(Instruction::jump_if_equal(number, 0, 1));
                    program.push(Instruction::give(Action::Allow));
                }
                Some(conditions) => {
                    let checked = restricted_program(conditions);
                    // `restricted` refused every restriction longer than a
                    // jump passes.
                    let past = u8::try_from(checked.len()).unwrap_or(u8::MAX);
                    program.push(Instruction::jump_if_equal(number, 0, past));
                    program.extend(checked);
                }
            }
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

    /// Why the list file `text` is not the list `trace` makes of it --
    /// every call a helper made once it was confined, its margin kept
    /// ([`AllowList::regenerated`]) -- as its file says it: the calls made
    /// that it does not hold and those it holds without a reason that were
    /// not made, or else that it is not written as a list is; none where it
    /// is that list, byte for byte. What a test of a helper's list says of
    /// its file, so that the file is that list or the test fails (§5d rule
    /// 32).
    ///
    /// # Errors
    ///
    /// As [`AllowList::read`], for a file that does not read.
    pub fn unlike(text: &str, trace: &[SystemCall]) -> Result<Option<String>, Error> {
        let kept = Self::read(text)?;
        let comparison = kept.compared(trace);
        let words = |calls: &BTreeSet<SystemCall>| {
            calls
                .iter()
                .map(|call| call.word())
                .collect::<Vec<_>>()
                .join(", ")
        };
        Ok(if !comparison.agrees() {
            Some(format!(
                "the helper made calls the list does not hold: [{}]; and the list holds calls it \
                 no longer made: [{}]",
                words(&comparison.new),
                words(&comparison.unused)
            ))
        } else if kept.regenerated(trace).to_string() != text {
            Some(
                "the list holds the calls made, and is not written as a list is: its heading, \
                 then a call a line in the order of their names, a reason after its call"
                    .to_owned(),
            )
        } else {
            None
        })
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
    use std::collections::BTreeSet;

    use atomos_syscall::memory::{Protection, SHM_EXEC, SHM_RDONLY};
    use atomos_syscall::seccomp::{
        AUDIT_ARCH_X86_64, Action, Argument, Half, Instruction, SystemCall, X32_SYSTEM_CALL_BIT,
    };
    use proptest::prelude::{any, prop, prop_oneof, proptest};

    use super::{
        AllowList, COMMANDED, Comparison, Condition, Entry, Error, PROTECTING, PROTECTIONS,
        Restricted, Restriction, held,
    };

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
                Instruction::load_argument(Argument::First, Half::High),
                Instruction::jump_if_equal(0, 0, 4),
                Instruction::load_argument(Argument::First, Half::Low),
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

    /// The filter's program run as the kernel runs a classic BPF program
    /// over `seccomp_data` (`net/core/filter.c`'s interpreter, for the
    /// instructions a filter of atomos's is made of: word loads, a mask,
    /// jumps on constants, returns), its instructions read back by their
    /// parts: the test's oracle for what a filter answers. The data is the
    /// kernel's layout, little-endian: the number, the architecture, the
    /// instruction pointer, then the six arguments.
    fn answered(program: &[Instruction], number: u32, arguments: [u64; 6]) -> u32 {
        let code = |instruction: Instruction| instruction.parts().0;
        let load = code(Instruction::load_system_call());
        let and = code(Instruction::and(0));
        let equal = code(Instruction::jump_if_equal(0, 0, 0));
        let at_least = code(Instruction::jump_if_at_least(0, 0, 0));
        let answer = code(Instruction::give(Action::Allow));
        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(&number.to_le_bytes());
        data.extend_from_slice(&AUDIT_ARCH_X86_64.to_le_bytes());
        data.extend_from_slice(&0_u64.to_le_bytes());
        for argument in arguments {
            data.extend_from_slice(&argument.to_le_bytes());
        }
        let mut accumulator = 0_u32;
        let mut at = 0_usize;
        loop {
            let (kind, if_true, if_false, constant) = program[at].parts();
            let next = at + 1;
            at = if kind == answer {
                return constant;
            } else if kind == load {
                let offset = usize::try_from(constant).expect("small");
                accumulator =
                    u32::from_le_bytes(data[offset..offset + 4].try_into().expect("four bytes"));
                next
            } else if kind == and {
                accumulator &= constant;
                next
            } else {
                let taken = if kind == equal {
                    accumulator == constant
                } else {
                    assert_eq!(kind, at_least, "an instruction atomos's filters hold");
                    accumulator >= constant
                };
                next + usize::from(if taken { if_true } else { if_false })
            };
        }
    }

    /// What the filter returns for `action`.
    fn returned(action: Action) -> u32 {
        Instruction::give(action).parts().3
    }

    /// A restriction's conditions.
    fn condition(argument: Argument, values: &[u64]) -> Condition {
        Condition {
            argument,
            values: values.iter().copied().collect(),
        }
    }

    /// Verifies: REQ-PERM-186. Technique: partition, boundary. Oracle: specification.
    ///
    /// A restricted call runs only where each of its arguments is one of
    /// its values -- the descriptor it is made on and the address it names
    /// --, and is otherwise answered as an unlisted call is: the process
    /// ended; either half of a word off is another value. An unrestricted
    /// call of the list runs whatever its arguments. The answers are
    /// seccomp(2)'s, the program run by the interpreter above.
    #[test]
    fn a_restricted_call_runs_only_where_every_condition_holds() {
        let list = AllowList::read("sendto\nsendmsg\nread\n")
            .expect("a list")
            .restricted([
                Restriction {
                    call: call("sendto"),
                    conditions: vec![
                        condition(Argument::First, &[4, 5]),
                        condition(Argument::Fifth, &[0]),
                        condition(Argument::Sixth, &[0]),
                    ],
                },
                Restriction {
                    call: call("sendmsg"),
                    conditions: vec![condition(Argument::First, &[3])],
                },
            ])
            .expect("restricted");
        let program = list.filter();
        let allow = returned(Action::Allow);
        let kill = returned(Action::KillProcess);
        let sendto = call("sendto").number();
        let sendmsg = call("sendmsg").number();
        let read = call("read").number();
        for (number, arguments, answer) in [
            (sendto, [4, 1, 60, 0, 0, 0], allow),
            (sendto, [5, 1, 60, 0, 0, 0], allow),
            (sendto, [3, 1, 60, 0, 0, 0], kill),
            (sendto, [6, 1, 60, 0, 0, 0], kill),
            // The same low word, another high one: another descriptor.
            (sendto, [(1 << 32) | 4, 1, 60, 0, 0, 0], kill),
            // An address named, or a length without one.
            (sendto, [4, 1, 60, 0, 0x7fff_0000_1000, 20], kill),
            (sendto, [4, 1, 60, 0, 0, 20], kill),
            (sendto, [4, 1, 60, 0, 1 << 32, 0], kill),
            (sendmsg, [3, 9, 0, 0, 0, 0], allow),
            (sendmsg, [4, 9, 0, 0, 0, 0], kill),
            (read, [77, 1, 2, 3, 4, 5], allow),
            (call("bind").number(), [4, 0, 0, 0, 0, 0], kill),
        ] {
            assert_eq!(
                answered(&program, number, arguments),
                answer,
                "{number} {arguments:?}"
            );
        }
        assert_eq!(
            list.restriction(call("sendmsg")),
            Some(&[condition(Argument::First, &[3])][..])
        );
        assert_eq!(list.restriction(call("read")), None);
    }

    /// Verifies: REQ-PERM-186. Technique: partition, boundary. Oracle:
    /// fcntl(2) -- `F_GETFD` is 1, `F_GETFL` 3, `F_DUPFD` 0.
    ///
    /// `fcntl` laid with the restriction to a descriptor's own flags runs
    /// with `F_GETFD` alone: reading or setting its status flags, copying
    /// it and the same low word under another high one end the process.
    #[test]
    fn fcntl_restricted_to_a_descriptor_s_own_flags_runs_with_f_getfd_alone() {
        let restriction = Restriction::descriptor_flags_read().expect("fcntl is named");
        assert_eq!(restriction.call, call("fcntl"));
        let list = AllowList::read("fcntl\nread\n")
            .expect("a list")
            .restricted([restriction])
            .expect("restricted");
        let program = list.filter();
        let fcntl = call("fcntl").number();
        for (command, answer) in [
            (1, returned(Action::Allow)),
            (3, returned(Action::KillProcess)),
            (4, returned(Action::KillProcess)),
            (0, returned(Action::KillProcess)),
            ((1 << 32) | 1, returned(Action::KillProcess)),
        ] {
            assert_eq!(
                answered(&program, fcntl, [5, command, 0, 0, 0, 0]),
                answer,
                "fcntl command {command}"
            );
        }
    }

    /// Verifies: REQ-PERM-186. Technique: partition. Oracle: the
    /// documentation of [`AllowList::made`] -- a list a program could not
    /// make holds why and no call.
    ///
    /// A program's list is made of its file and its restrictions; a file
    /// that does not read, a restriction of a call the kernel does not
    /// know, and one the list refuses each leave a list of no call that
    /// says why, never a list of the file's calls without the restriction.
    #[test]
    fn a_list_not_made_holds_why_and_no_call() {
        let flags_read = Restriction::descriptor_flags_read;
        let made = AllowList::made("fcntl\nread\n", [flags_read()]);
        assert_eq!(made.unmade(), None);
        assert!(made.restriction(call("fcntl")).is_some());
        assert_eq!(AllowList::made("read\n", []).unmade(), None);
        for (unmade, why) in [
            (
                AllowList::made("nosuchcall\n", []),
                "line 1 names no system call: \"nosuchcall\" is no system call that Linux 6.12 \
                 knows on x86-64",
            ),
            (
                AllowList::made("read\n", [None]),
                "a restriction names a call Linux 6.12 does not know",
            ),
            (
                AllowList::made("read\n", [flags_read()]),
                "fcntl is restricted, and the list does not hold it",
            ),
        ] {
            assert_eq!(unmade.unmade(), Some(why));
            assert_eq!(unmade.entries(), &[] as &[Entry]);
        }
    }

    /// Verifies: REQ-PERM-186. Technique: decision table. Oracle: the
    /// rule of [`COMMANDED`] -- a list that holds a call whose meaning lies
    /// in a command says how it is restricted or why it is not.
    ///
    /// Each call of [`COMMANDED`] on a list is unsaid until its program
    /// restricts it or says why not; a call outside it is never unsaid and
    /// may not be said unrestricted; a reason with no words, a call the list
    /// does not hold, and saying both are refused.
    #[test]
    fn a_list_says_how_each_commanded_call_is_restricted_or_why_not() {
        let list = || AllowList::read("fcntl\nioctl\nprctl\nread\nsocket\n").expect("a list");
        assert_eq!(list().unsaid().map(|(call, _)| call), Some(call("fcntl")));
        let flags_read = Restriction::descriptor_flags_read().expect("fcntl is named");
        let said = list()
            .restricted([flags_read.clone()])
            .and_then(|list| list.unrestricted(call("ioctl"), "the terminal's size"))
            .and_then(|list| list.unrestricted(call("prctl"), "its thread's name"))
            .expect("said");
        assert_eq!(said.unsaid().map(|(call, _)| call), Some(call("socket")));
        let all = said
            .unrestricted(call("socket"), "its one connection")
            .expect("said");
        assert_eq!(all.unsaid(), None);
        assert_eq!(
            AllowList::read("read\nwrite\n").expect("a list").unsaid(),
            None
        );
        // The traced run's list says every one unrestricted, and holds no
        // call no helper may make.
        let traced = AllowList::traced_run();
        assert_eq!(traced.unsaid(), None);
        assert_eq!(traced.refused(), None);
        assert!(COMMANDED.iter().all(|&(name, _)| {
            traced
                .entries()
                .iter()
                .any(|entry| entry.call.word() == name)
        }));
        for (refused, answer) in [
            (
                list().unrestricted(call("read"), "a reason"),
                Restricted::Uncommanded(call("read")),
            ),
            (
                list().unrestricted(call("ioctl"), " "),
                Restricted::Unreasoned(call("ioctl")),
            ),
            (
                list().unrestricted(call("bind"), "a reason"),
                Restricted::Unlisted(call("bind")),
            ),
            (
                list()
                    .restricted([flags_read.clone()])
                    .and_then(|list| list.unrestricted(call("fcntl"), "a reason")),
                Restricted::Twice(call("fcntl")),
            ),
            (
                list()
                    .unrestricted(call("fcntl"), "a reason")
                    .and_then(|list| list.restricted([flags_read.clone()])),
                Restricted::Twice(call("fcntl")),
            ),
        ] {
            assert_eq!(refused.map(drop), Err(answer));
        }
    }

    /// Verifies: REQ-PERM-186. Technique: partition, boundary. Oracle: specification.
    ///
    /// The restrictions a list refuses, each by why: the longest a jump of
    /// classic BPF's eight bits passes, and one value more.
    #[test]
    fn a_restriction_that_would_allow_more_or_nothing_is_refused() {
        let list = AllowList::read("sendto\nclone\n").expect("a list");
        let on = |call_name: &str, conditions: Vec<Condition>| Restriction {
            call: call(call_name),
            conditions,
        };
        let first = |values: &[u64]| condition(Argument::First, values);
        for (restrictions, refused) in [
            (
                vec![on("bind", vec![first(&[3])])],
                Restricted::Unlisted(call("bind")),
            ),
            (
                vec![
                    on("sendto", vec![first(&[3])]),
                    on("sendto", vec![first(&[4])]),
                ],
                Restricted::Twice(call("sendto")),
            ),
            (
                vec![on("sendto", vec![])],
                Restricted::Empty(call("sendto")),
            ),
            (
                vec![on("sendto", vec![first(&[])])],
                Restricted::Empty(call("sendto")),
            ),
            (
                vec![on("sendto", vec![first(&[3]), first(&[4])])],
                Restricted::ArgumentTwice {
                    call: call("sendto"),
                    argument: Argument::First,
                },
            ),
            (vec![on("clone", vec![first(&[0])])], Restricted::Clone),
            (
                vec![on("restart_syscall", vec![first(&[0])])],
                Restricted::Always,
            ),
        ] {
            assert_eq!(list.clone().restricted(restrictions), Err(refused));
        }
        // One condition of 63 values takes 4 * 63 + 2 = 254 instructions,
        // which a jump passes; 64 take 258, which none does.
        let values = |count: u64| (0..count).collect::<Vec<_>>();
        assert!(
            list.clone()
                .restricted([on("sendto", vec![first(&values(63))])])
                .is_ok()
        );
        assert_eq!(
            list.restricted([on("sendto", vec![first(&values(64))])]),
            Err(Restricted::TooLong(call("sendto")))
        );
        assert_eq!(
            Restricted::Unlisted(call("bind")).to_string(),
            "bind is restricted, and the list does not hold it"
        );
    }

    /// Verifies: REQ-PERM-186. Technique: state-transition. Oracle: specification.
    ///
    /// A restriction is the program's: the list written holds none, and the
    /// list read back from it none.
    #[test]
    fn a_restricted_list_is_written_as_its_calls_alone() {
        let plain = AllowList::read("sendmsg\n").expect("a list");
        let restricted = plain
            .clone()
            .restricted([Restriction {
                call: call("sendmsg"),
                conditions: vec![condition(Argument::First, &[3])],
            }])
            .expect("restricted");
        assert_eq!(restricted.to_string(), plain.to_string());
        assert_eq!(AllowList::read(&restricted.to_string()), Ok(plain));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PERM-186. Technique: property. Oracle: specification.
        ///
        /// Whatever the restrictions and the arguments, the filter answers
        /// as the specification says: a restricted call runs exactly where
        /// every condition holds, a listed one always, an unlisted one never.
        #[test]
        fn the_filter_answers_as_its_restrictions_say(
            held in prop::collection::btree_map(0..6_usize, prop::collection::btree_set(prop::sample::select(vec![0_u64, 1, 3, 4, 0xffff_ffff, 1 << 32, u64::MAX]), 1..4), 1..4),
            arguments in prop::array::uniform6(prop::sample::select(vec![0_u64, 1, 3, 4, 0xffff_ffff, 1 << 32, (1 << 32) | 4, u64::MAX])),
            which in 0..3_usize,
        ) {
            let conditions: Vec<Condition> = held
                .iter()
                .map(|(&index, values)| Condition { argument: Argument::ALL[index], values: values.clone() })
                .collect();
            let list = AllowList::read("sendto\nread\n")
                .expect("a list")
                .restricted([Restriction { call: call("sendto"), conditions: conditions.clone() }])
                .expect("restricted");
            let program = list.filter();
            let (number, expected) = match which {
                0 => (
                    call("sendto").number(),
                    conditions.iter().all(|held| {
                        held.values.contains(&arguments[Argument::ALL.iter().position(|&argument| argument == held.argument).expect("one of six")])
                    }),
                ),
                1 => (call("read").number(), true),
                _ => (call("connect").number(), false),
            };
            let answer = returned(if expected { Action::Allow } else { Action::KillProcess });
            proptest::prop_assert_eq!(answered(&program, number, arguments), answer);
        }
    }
    /// The breakers of [`AllowList::unlike`] (REQ-CI-796): the list the
    /// trace makes, its margin kept, is nothing unlike; a file holding
    /// another call, one missing a call made, one written otherwise -- a
    /// comment of its own, the calls out of their order -- each is said,
    /// and one that does not read is refused.
    ///
    /// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
    #[test]
    fn a_list_file_is_unlike_the_trace_s_list_in_its_calls_or_its_form() {
        let margin = Entry {
            call: call("getrandom"),
            reason: Some("its randomness, drawn once".to_owned()),
        };
        let trace = [call("read"), call("write"), call("read")];
        let list = AllowList::of([margin.clone()]).regenerated(&trace);
        let text = list.to_string();
        assert_eq!(AllowList::unlike(&text, &trace).expect("read"), None);
        let other = AllowList::of([
            margin.clone(),
            Entry {
                call: call("read"),
                reason: None,
            },
            Entry {
                call: call("close"),
                reason: None,
            },
        ])
        .to_string();
        assert_eq!(
            AllowList::unlike(&other, &trace).expect("read"),
            Some(
                "the helper made calls the list does not hold: [write]; and the list holds calls \
                 it no longer made: [close]"
                    .to_owned()
            )
        );
        let commented = format!("{text}# a line of its own\n");
        let reordered = text.replacen("read\nwrite\n", "write\nread\n", 1);
        assert_ne!(reordered, text);
        for otherwise in [commented, reordered] {
            assert!(
                AllowList::unlike(&otherwise, &trace)
                    .expect("read")
                    .is_some_and(|why| why.starts_with("the list holds the calls made")),
                "{otherwise}"
            );
        }
        assert!(AllowList::unlike("no-such-call\n", &trace).is_err());
    }

    /// The protection words a property draws from beside any word at all:
    /// the two the filter lets run, each with `PROT_EXEC` beside it, read
    /// alone and with execution, `PROT_WRITE` alone and with execution,
    /// and words with bits no protection here has -- `PROT_SEM`,
    /// `PROT_GROWSDOWN`, a high half.
    const WORDS: [u64; 12] = [
        0,
        1,
        3,
        4,
        5,
        7,
        2,
        6,
        0x8,
        0x0100_0001,
        (1 << 32) | 3,
        u64::MAX,
    ];

    /// Verifies: REQ-PERM-293. Technique: partition, boundary. Oracle:
    /// mmap(2) and mprotect(2) -- `PROT_READ` 1, `PROT_WRITE` 2,
    /// `PROT_EXEC` 4 --, shmop(2) -- `SHM_RDONLY` 010000, `SHM_EXEC`
    /// 0100000 --, the answers seccomp(2)'s.
    ///
    /// A list that holds the calls that give memory a protection lets
    /// each run only with a word its programs were measured to give: no
    /// protection, read and write; any word with `PROT_EXEC`, read alone,
    /// `PROT_WRITE` alone, a bit no protection has or anything in its high
    /// half ends the process. `shmat` runs with no flag or
    /// `SHM_RDONLY` alone, and `SHM_EXEC` ends it. The rule is the list's
    /// own: a list that restricts other calls holds it too, and a call
    /// the list does not hold ends the process whatever its word. The run
    /// a list is traced from alone lets every word run, so that its trace
    /// sees what a helper gives.
    #[test]
    fn the_filter_lets_memory_be_given_only_a_protection_that_makes_nothing_runnable() {
        let list = AllowList::read("mmap\nmprotect\npkey_mprotect\nshmat\nsendmsg\nread\n")
            .expect("a list")
            .restricted([Restriction {
                call: call("sendmsg"),
                conditions: vec![condition(Argument::First, &[3])],
            }])
            .expect("restricted");
        let program = list.filter();
        let allow = returned(Action::Allow);
        let kill = returned(Action::KillProcess);
        for name in ["mmap", "mprotect", "pkey_mprotect"] {
            let number = call(name).number();
            for (word, answer) in [
                (0, allow),
                (3, allow),
                (1, kill),
                (4, kill),
                (5, kill),
                (7, kill),
                (2, kill),
                (6, kill),
                (0x0100_0001, kill),
                ((1 << 32) | 3, kill),
                (u64::MAX, kill),
            ] {
                assert_eq!(
                    answered(&program, number, [0x7f00_0000_0000, 4096, word, 2, 5, 0]),
                    answer,
                    "{name} {word:#x}"
                );
            }
        }
        let shmat = call("shmat").number();
        let (read_only, runnable) = (
            u64::from(SHM_RDONLY.unsigned_abs()),
            u64::from(SHM_EXEC.unsigned_abs()),
        );
        for (flags, answer) in [
            (0, allow),
            (read_only, allow),
            (runnable, kill),
            (runnable | read_only, kill),
            (0o20000, kill),
        ] {
            assert_eq!(
                answered(&program, shmat, [7, 0, flags, 0, 0, 0]),
                answer,
                "shmat {flags:#o}"
            );
        }
        assert_eq!(
            answered(&program, call("sendmsg").number(), [4, 0, 0, 0, 0, 0]),
            kill
        );
        assert_eq!(
            answered(&program, call("read").number(), [5, 0, 7, 0, 0, 0]),
            allow
        );
        let unlisted = AllowList::read("read\n").expect("a list").filter();
        assert_eq!(
            answered(&unlisted, call("mmap").number(), [0, 4096, 3, 2, 5, 0]),
            kill
        );
        // The run a list is traced from lets each protection run, so that
        // its trace sees it; a list read from a file never does.
        let traced = AllowList::traced_run().filter();
        for name in ["mmap", "mprotect", "pkey_mprotect", "shmat"] {
            assert_eq!(
                answered(&traced, call(name).number(), [0, 4096, 7, 2, 5, 0]),
                allow,
                "{name} traced"
            );
        }
    }

    /// Verifies: REQ-PERM-293, REQ-PERM-186. Technique: decision table.
    /// Oracle: specification -- the filter holds these calls itself.
    ///
    /// Each call that gives memory a protection is named, held by the
    /// filter to its third argument, and refused a restriction of its
    /// program's, as `clone` is; none may be said unrestricted; no
    /// protection the filter lets run makes a page runnable; a call that
    /// gives none is held to nothing.
    #[test]
    fn the_calls_that_give_memory_a_protection_are_the_filter_s_to_hold() {
        // The calls the filter holds are those named, and no other.
        let holding: BTreeSet<&str> = (0..=u32::from(u16::MAX))
            .filter_map(SystemCall::from_number)
            .filter(|&drawn| held(drawn).is_some())
            .map(SystemCall::word)
            .collect();
        assert_eq!(
            holding,
            PROTECTING
                .iter()
                .map(|&(name, _)| name)
                .collect::<BTreeSet<_>>()
        );
        for &(name, what) in PROTECTING {
            let protecting = call(name);
            let condition = held(protecting).expect("held");
            assert_eq!(condition.argument, Argument::Third, "{name}: {what}");
            assert!(
                condition
                    .values
                    .iter()
                    .all(|&word| word & u64::from(Protection::EXEC.bits()) == 0
                        && word & u64::from(SHM_EXEC.unsigned_abs()) == 0),
                "{name}"
            );
            let list = AllowList::read(name).expect("a list");
            assert_eq!(
                list.clone().restricted([Restriction {
                    call: protecting,
                    conditions: vec![condition.clone()],
                }]),
                Err(Restricted::Protecting(protecting))
            );
            assert_eq!(
                list.unrestricted(protecting, "a reason").map(drop),
                Err(Restricted::Uncommanded(protecting))
            );
        }
        assert!(
            PROTECTIONS
                .iter()
                .all(|protection| !protection.contains(Protection::EXEC))
        );
        for name in ["mremap", "munmap", "brk", "madvise", "read"] {
            assert_eq!(held(call(name)), None, "{name}");
        }
        assert_eq!(
            Restricted::Protecting(call("mmap")).to_string(),
            "mmap is restricted by the list itself, to protections that make nothing runnable"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PERM-293. Technique: property. Oracle:
        /// specification.
        ///
        /// Whatever else a list holds, its filter answers a call that gives
        /// memory a protection -- a word drawn from the edges of the rule or
        /// any word at all -- as the rule says: where the list holds it,
        /// it runs exactly with a word of [`PROTECTIONS`] -- never one with
        /// `PROT_EXEC` --, and where it does not, never.
        #[test]
        fn every_list_s_filter_lets_no_protection_make_memory_runnable(
            picked in prop::collection::vec(0..375_usize, 0..40),
            which in 0..3_usize,
            word in prop_oneof![prop::sample::select(WORDS.to_vec()), any::<u64>()],
            listed in any::<bool>(),
        ) {
            let protecting = call(["mmap", "mprotect", "pkey_mprotect"][which]);
            let mut entries: Vec<Entry> = picked
                .into_iter()
                .filter_map(|index| SystemCall::from_number(u32::try_from(index).ok()?))
                .filter(|&drawn| super::why_refused(drawn).is_none() && drawn != protecting)
                .map(|drawn| Entry { call: drawn, reason: None })
                .collect();
            if listed {
                entries.push(Entry { call: protecting, reason: None });
            }
            let program = AllowList::of(entries).filter();
            let runs = listed
                && PROTECTIONS.iter().any(|protection| u64::from(protection.bits()) == word);
            proptest::prop_assert!(!runs || word & u64::from(Protection::EXEC.bits()) == 0);
            let answer = returned(if runs { Action::Allow } else { Action::KillProcess });
            proptest::prop_assert_eq!(
                answered(&program, protecting.number(), [0, 4096, word, 0x22, u64::MAX, 0]),
                answer
            );
        }
    }
}

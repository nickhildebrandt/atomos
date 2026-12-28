// SPDX-License-Identifier: Apache-2.0

//! `atomos-crash-handler`: what the kernel starts for every process that a
//! signal whose action is a core dump ends (`SIGSEGV`, `SIGABRT`, `SIGBUS`
//! and their kind, signal(7)), as `kernel.core_pattern` names it
//! ([`PATTERN`]). It says the crash once in the journal and keeps nothing.
//!
//! ## Why atomos has a handler of its own
//!
//! systemd's, `systemd-coredump`, says a crash in the journal with the
//! crashed process's environment, its command line, every file it held
//! open, its working directory and its whole memory map
//! (`COREDUMP_ENVIRON`, `COREDUMP_CMDLINE`, `COREDUMP_OPEN_FDS`,
//! `COREDUMP_CWD`, `COREDUMP_PROC_MAPS`, systemd 257's `coredump.c`,
//! `gather_pid_metadata_from_procfs`) whatever it is told to keep: no
//! setting of `coredump.conf(5)` leaves them out, and `Storage=none` with
//! `ProcessSizeMax=0` drops only the core (measured in QEMU, measurement
//! 0410). A token in a variable, a document's name in an argument or an
//! open file would stand in the journal and in every copy of it -- what the
//! owner's rule forbids at any level (D-20261225-0413: secrets never). Not
//! handing a crash to anybody (an empty pattern) keeps the secret out but
//! says nothing of a crash of a process that is no unit's main process, nor
//! the build it was; so atomos says the crash itself, and reads nothing it
//! could not say.
//!
//! ## What it reads, and what it never reads
//!
//! The kernel starts it as root with every capability, its standard input
//! the core's stream, a pidfd of the crashed process at the descriptor
//! `%F` names (Linux 6.16, 6.12.32 in Debian's), and nothing else -- no
//! environment, no standard output ([`arguments`]). It reads, of the
//! crashed process, under `/proc/<pid>` ([`process`]):
//!
//! - the crashing thread's `stat`: that the thread is dumping its core
//!   (`PF_DUMPCORE`), and its instruction pointer, which the kernel shows
//!   of a dumping thread alone (`fs/proc/array.c`) -- a register, not the
//!   memory ([`stat`]);
//! - the link `exe`: the program's file, said by its file name, and its
//!   build identifier ([`elf`]);
//! - of `maps`, the one mapping that holds the instruction pointer, and,
//!   where it maps a file's instructions, that file through `map_files`,
//!   which names the very file mapped, never a path that could be swapped
//!   ([`maps`]): a mapping that may not run -- a document mapped to be
//!   read, which a jump into it faults in -- and the kernel's names for
//!   memory (`/memfd:`, `/SYSV`, `/dev/`) are no file, and unnamed;
//! - `cgroup`: the units it ran in, read by the one reader of that file
//!   (`atomos_peer::unit`).
//!
//! It never reads its standard input -- the memory -- nor `environ`,
//! `cmdline`, `fd`, `cwd`, `root` or `mountinfo`, and of `maps` it keeps the
//! one mapping and says only that mapping's file name, and that only where
//! the file reads as a program's or a library's. The kernel's own
//! name for the thread (`comm`) is not said either: a program names its
//! threads, and a name it gives may be a document's.
//!
//! ## Who parses what
//!
//! As root, the handler parses only what the kernel writes: the pidfd's
//! information, the thread's `stat` past the thread's name -- read from
//! the last `)` on, so that no name moves a field -- and of each line of
//! `maps` its range and its permissions ([`maps::ranged`]). The bytes the
//! crashed process's user may shape -- the thread's name, which it skips,
//! the `exe` link's path, the paths in `maps` and `cgroup`, whose groups
//! below a person's own manager she names -- it keeps unread, and it opens
//! the program's file and the crash site's file by the process's own
//! links, a regular file on a file system of the machine's own alone.
//! Then it gives up root's user for its own account's, and hands what it
//! kept and the two open files to its reading helper ([`reading`]): its
//! own program, started through `atomos_confinement::launch`, which
//! confines itself in all five layers of decision 0139 before it reads a
//! byte, looks up nothing by a path, parses the paths, the control group
//! and the ELF headers, and answers. A helper that fails, is refused its
//! confinement or passes the deadline costs the crash its details alone:
//! it is said by the kernel's words, and why the rest is missing. A crash
//! is never lost, and never parsed unconfined instead.
//!
//! ## In what order, and why it holds
//!
//! The pidfd names the process for as long as it is open, whatever takes
//! its number later. The handler reads `/proc/<pid>` by the number while
//! the crashed process waits for it: the kernel waits on the core's stream
//! until the handler closes it (`kernel.core_pipe_limit`, which the
//! hardening module sets, makes it wait for the handler's end too), so the
//! process cannot end and its number go to another -- unless it is killed
//! meanwhile, which the pidfd tells: everything read is said only where the
//! pidfd's process is still there after the last read, and the stat read
//! first says the thread is the dumping one. Then it becomes its own
//! account's ([`ACCOUNT`]), whose user and group the pattern itself names
//! ([`USER`], [`GROUP`]) -- the kernel's words, which need no service, so
//! that a crash before any service answers, early in a boot or late in a
//! shutdown, is said whole (decision 0317 as amended 2026-12-27) -- which
//! takes every capability with root's user, starts the reading helper, and
//! says the crash ([`report`]). A file on a file system another machine or
//! a process serves is not opened to be read: it is told by a descriptor
//! that opens nothing (`O_PATH`) and by `fstatfs(2)`, which such a file
//! system's server answers or not. The whole reading, those calls and the
//! helper's answer among it, runs under a deadline
//! ([`program::DEADLINE`]), past which the crash is said without it: the
//! crashed process waits for the handler, and a call that never answered
//! would hold it.
//!
//! A crash of the reading helper starts no other handler: confined, it is
//! not dumpable, and the kernel hands no such process to a handler; before
//! that, it is a process of the handler's own account, whose crash the
//! handler reads no further and starts no helper for ([`program`]).
//!
//! ## What a developer gets
//!
//! The program, its units, the signal, the program's build identifier, and
//! the crash site: the module the instruction was in, that module's build
//! identifier, and the instruction's address within it as the module's own
//! ELF headers number it, which a symbolizer resolves against the module's
//! debugging information (`llvm-symbolizer --obj=<module> <address>`).
//! A backtrace beyond that frame is the stack, the memory itself, and is
//! not read.
//!
//! ## Where it says it
//!
//! In journald, by its native protocol, without waiting; where journald
//! does not take it at once, in the kernel's log, which journald reads once
//! it runs again ([`told`]). The crashed process waits for the handler's
//! end, so the handler waits on nothing for ever.

#![forbid(unsafe_code)]

pub mod arguments;
pub mod elf;
pub mod exchange;
pub mod maps;
pub mod process;
pub mod program;
pub mod reading;
pub mod report;
pub mod stat;
pub mod told;

/// Where an image carries the program.
pub const PROGRAM: &str = "/usr/lib/atomos/atomos-crash-handler";

/// `kernel.core_pattern`, as the hardening module sets it: a pipe to the
/// program, with the crashed process's ID and the crashing thread's in the
/// initial namespaces (`%P`, `%I`), the signal (`%s`), the process's real
/// user (`%u`) and the descriptor of the pidfd the kernel hands over (`%F`),
/// then the handler's own account's user and group ([`USER`], [`GROUP`]) as
/// literal words, in that order ([`arguments`]).
pub const PATTERN: &str = "|/usr/lib/atomos/atomos-crash-handler %P %I %s %u %F 641 641";

/// The user of the handler's own account ([`ACCOUNT`]): the number its name
/// leads to, which the account is one of those always given (decision 0295,
/// `atomos_config::accounts::NUMBERED_BY_NAME`), so that the build knows it
/// before it makes the image and writes it into [`PATTERN`]; the account
/// module makes the account at it or refuses the build. atomos-config's
/// tests hold it equal to the number the name leads to.
pub const USER: u32 = 641;

/// The group of the handler's own account: the same number as its user
/// ([`USER`]), which the hardening module holds the account's own group to,
/// or refuses the build.
pub const GROUP: u32 = 641;

/// The handler's own account, which it becomes before it starts the
/// reading helper, which runs as it, confined, and parses anything the
/// crashed process's user may have shaped: a service account the hardening
/// module makes on every image, which nothing else runs as, so that a
/// defect of a parser has neither root's files nor another program's
/// processes to reach. Not `nobody`, which the test daemon's
/// claims run programs as on every machine, and not a `DynamicUser=` of
/// systemd's, which the kernel's helper, started by no unit, cannot have.
/// Its numbers are the kernel's words ([`USER`], [`GROUP`]), never a
/// service's answer; where they name root's, the handler parses nothing.
pub const ACCOUNT: &str = "atomos-crash";

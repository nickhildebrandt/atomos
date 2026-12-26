// SPDX-License-Identifier: Apache-2.0

//! The handler's run end to end, but for the kernel: a process of the
//! test's own (`sleep`) stands for the crashed one, its pidfd handed over
//! at a descriptor as the kernel hands it, and what the kernel shows of a
//! process that dumps its core laid in a directory of the test's -- its
//! thread's `stat`, its links, its mappings, its group -- with the test's
//! own program as the program's and the crash site's file, whose build
//! identifier is known; journald a datagram socket of the test's, and the
//! kernel's log a file of the test's.
//!
//! Requirement (crashsecrets): a crash is said once, by its program, its
//! units, its signal, the build identifiers and the address within the
//! module, and by nothing the process holds; where the process cannot be
//! shown to be the crashed one, by the kernel's words alone, and why.
//! Technique: scenario per way through the run. Oracle: the datagram
//! journald was sent, field by field.

use std::os::fd::{AsFd as _, AsRawFd as _, IntoRawFd as _, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::process::Child;
use std::time::Duration;

use atomos_crash_handler::ACCOUNT;
use atomos_crash_handler::elf;
use atomos_crash_handler::process::Roots;
use atomos_crash_handler::program::{DEADLINE, NAME, Relinquish, started};
use atomos_crash_handler::told::Told;
use atomos_syscall::io::{FdFlags, fcntl_setfd};
use atomos_syscall::process::{Gid, PidfdFlags, Uid, pidfd_open, waitid_pidfd};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, WaitIdOptions};

/// Where the test's program's text is mapped, in the process laid out.
const START: u64 = 0x5612_a000_0000;

/// A process of the test's own, its pidfd, and its /proc laid out.
struct Laid {
    child: Child,
    directory: tempfile::TempDir,
    journal: UnixDatagram,
}

impl Drop for Laid {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Laid {
    /// A sleeping child, and beside it a directory with `processes/<id>`
    /// empty, journald's socket, and the account databases with the
    /// handler's own account in them ([`USER`], [`GROUP`]).
    fn new() -> Self {
        let child = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(
            directory
                .path()
                .join(format!("processes/{}/task", child.id())),
        )
        .expect("the process's directory");
        let journal =
            UnixDatagram::bind(directory.path().join("journal")).expect("journald's socket");
        std::fs::create_dir(directory.path().join("etc")).expect("the databases' directory");
        std::fs::write(
            directory.path().join("etc/passwd"),
            format!(
                "root:x:0:0:root:/root:/bin/bash\nnot an entry\n\
                 {ACCOUNT}:x:{USER}:{GROUP}:{ACCOUNT}:/nonexistent:/usr/sbin/nologin\n"
            ),
        )
        .expect("passwd");
        std::fs::write(
            directory.path().join("etc/group"),
            format!("root:x:0:\n{ACCOUNT}:x:{GROUP}:\n"),
        )
        .expect("group");
        Self {
            child,
            directory,
            journal,
        }
    }

    fn process(&self) -> PathBuf {
        self.directory
            .path()
            .join(format!("processes/{}", self.child.id()))
    }

    fn pid(&self) -> Pid {
        Pid::from_child(self.child.id()).expect("an ID")
    }

    /// Its thread's stat, dumping or not, at `instruction`.
    fn stat(&self, flags: u64, instruction: u64) {
        let thread = self.process().join(format!("task/{}", self.child.id()));
        std::fs::create_dir_all(&thread).expect("the thread's directory");
        std::fs::write(
            thread.join("stat"),
            format!(
                "{} (a (b)) S 1 2 3 0 -1 {flags} 0 0 0 0 1 0 0 0 20 0 1 0 5 6 7 8 9 10 11 12 \
                 {instruction} 0 0 0 0 0 0 0 17 1 0 0 0 0 0\n",
                self.child.id()
            ),
        )
        .expect("the stat");
    }

    /// The whole process as a crash leaves it: dumping at the test's
    /// program's offset 0x40 in its text's mapping, a library's, under an
    /// app's unit of user 1000's manager.
    fn crashed(&self) {
        self.stat(0x40_0240, START + 0x40);
        let program = std::env::current_exe().expect("the test's program");
        let process = self.process();
        std::os::unix::fs::symlink(&program, process.join("exe")).expect("exe");
        std::fs::write(
            process.join("maps"),
            format!(
                "{START:x}-{:x} r-xp 00000000 fd:01 7 /usr/lib/x86_64-linux-gnu/libz.so.1 \
                 (deleted)\n7f0000000000-7f0000001000 r--s 00000000 fd:02 9 /home/ada/a \
                 letter.txt\n",
                START + 0x1000
            ),
        )
        .expect("maps");
        std::fs::create_dir(process.join("map_files")).expect("map_files");
        std::os::unix::fs::symlink(
            &program,
            process.join(format!("map_files/{START:x}-{:x}", START + 0x1000)),
        )
        .expect("the mapped file");
        std::fs::write(
            process.join("cgroup"),
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-x.service\n",
        )
        .expect("cgroup");
    }

    /// journald's socket and the kernel's log beside it, which a test lays
    /// where it reads it.
    fn told(&self) -> Told {
        Told::to(
            &self.directory.path().join("journal"),
            &self.directory.path().join("kmsg"),
            NAME,
        )
    }

    fn roots(&self) -> Roots {
        Roots {
            processes: self.directory.path().join("processes"),
            descriptors: PathBuf::from("/proc/self/fdinfo"),
            accounts: self.directory.path().join("etc"),
        }
    }

    /// The handler run with `words`, its status, and what journald was
    /// sent.
    fn run(&self, words: &[String], relinquish: Relinquish) -> (u8, String) {
        let status = started(words, &self.roots(), self.told(), relinquish, DEADLINE);
        self.journal.set_nonblocking(true).expect("not blocking");
        let mut datagram = vec![0_u8; 64 * 1024];
        let said = self.journal.recv(&mut datagram).map_or_else(
            |_| String::new(),
            |length| String::from_utf8_lossy(&datagram[..length]).into_owned(),
        );
        (status, said)
    }

    /// The kernel's words for the child: `process`, its thread, `SIGSEGV`,
    /// user 1000, and the pidfd at `descriptor`.
    fn words(&self, process: u32, descriptor: i32) -> Vec<String> {
        [
            process.to_string(),
            self.child.id().to_string(),
            "11".to_owned(),
            "1000".to_owned(),
            descriptor.to_string(),
        ]
        .to_vec()
    }

    /// A pidfd of the child, handed over as the kernel hands it: not closed
    /// on exec, its number given away.
    fn handed(&self) -> i32 {
        let pidfd = pidfd_open(self.pid(), PidfdFlags::empty()).expect("a pidfd");
        fcntl_setfd(pidfd.as_fd(), FdFlags::empty()).expect("inheritable");
        pidfd.into_raw_fd()
    }
}

/// The handler's own account's user and group, as the databases laid
/// name them.
const USER: u32 = 990;
const GROUP: u32 = 991;

/// The handler's giving up of its powers, stood in for: the test's process
/// keeps its own, which the other tests of this binary need, and the real
/// one is `tests/relinquished.rs`'s, in a process of its own. It refuses
/// any user and group but the handler's own account's.
fn relinquished(user: Uid, group: Gid) -> Result<(), Errno> {
    if (user.as_raw(), group.as_raw()) == (USER, GROUP) {
        Ok(())
    } else {
        Err(Errno::INVAL)
    }
}

/// The test's own program's build identifier, as the handler reads it.
fn own_build_id() -> String {
    let program = std::fs::File::open(std::env::current_exe().expect("the program"))
        .expect("the program's file");
    elf::read(&program)
        .expect("an ELF file")
        .build_id
        .expect("a build identifier")
}

fn holds(said: &str, lines: &[&str]) {
    for line in lines {
        assert!(said.contains(line), "{line:?} is not in\n{said}");
    }
}

#[test]
fn a_crash_is_said_by_its_program_units_signal_build_and_address() {
    let laid = Laid::new();
    laid.crashed();
    let (status, said) = laid.run(&laid.words(laid.child.id(), laid.handed()), relinquished);
    assert_eq!(status, 0);
    let program = std::env::current_exe().expect("the program");
    let name = program
        .file_name()
        .expect("a name")
        .to_string_lossy()
        .into_owned();
    let build_id = own_build_id();
    holds(
        &said,
        &[
            "PRIORITY=2\n",
            "SYSLOG_IDENTIFIER=atomos-crash-handler\n",
            "MESSAGE_ID=e8f49f592c9c4cb4be4ecc0560ac0900\n",
            &format!("COREDUMP_PID={}\n", laid.child.id()),
            "COREDUMP_UID=1000\n",
            "COREDUMP_SIGNAL_NAME=SIGSEGV\n",
            "COREDUMP_UNIT=user@1000.service\n",
            "COREDUMP_USER_UNIT=app-x.service\n",
            &format!("ATOMOS_PROGRAM={name}\n"),
            &format!("ATOMOS_BUILD_ID={build_id}\n"),
            "ATOMOS_CRASH_MODULE=libz.so.1\n",
            &format!("ATOMOS_CRASH_MODULE_BUILD_ID={build_id}\n"),
            "ATOMOS_CRASH_ADDRESS=0x40\n",
        ],
    );
    // Nothing of the other mapping, nor the thread's own name.
    for never in ["letter", "/home", "(a (b))", "a (b)"] {
        assert!(!said.contains(never), "{never:?} in\n{said}");
    }
}

#[test]
fn a_document_of_a_name_not_utf8_mapped_elsewhere_leaves_the_crash_site_said() {
    // Requirement (crashsecrets, review finding 6): the kernel writes a
    // mapped file's path as its bytes; one that is no UTF-8 -- a document
    // of a Latin-1 name -- loses the crash site no more than its own line.
    // Technique: such a line laid before the crash site's. Oracle: the
    // entry's crash site.
    let laid = Laid::new();
    laid.crashed();
    let maps = laid.process().join("maps");
    let mut text =
        b"7e0000000000-7e0000001000 r--s 00000000 fd:02 9 /home/ada/caf\xe9.txt\n".to_vec();
    text.extend_from_slice(&std::fs::read(&maps).expect("maps"));
    std::fs::write(&maps, text).expect("maps");
    let (status, said) = laid.run(&laid.words(laid.child.id(), laid.handed()), relinquished);
    assert_eq!(status, 0);
    holds(
        &said,
        &[
            "ATOMOS_CRASH_MODULE=libz.so.1\n",
            "ATOMOS_CRASH_ADDRESS=0x40\n",
        ],
    );
}

#[test]
fn a_process_read_in_part_is_said_as_far_as_it_was_read() {
    let laid = Laid::new();
    laid.stat(0x200, 0x10);
    std::fs::write(
        laid.process().join("maps"),
        "0-1000 r-xp 0 00:00 0 [vdso]\n",
    )
    .expect("maps");
    std::fs::write(
        laid.process().join("cgroup"),
        "0::/system.slice/a.service\n",
    )
    .expect("cgroup");
    let (status, said) = laid.run(&laid.words(laid.child.id(), laid.handed()), relinquished);
    assert_eq!(status, 0);
    holds(
        &said,
        &[
            "COREDUMP_UNIT=a.service\n",
            "ATOMOS_CRASH_ADDRESS=0x10\n",
            " (a program) of user 1000 in a.service was ended by SIGSEGV, at 0x10 in no file;",
        ],
    );
    for never in [
        "ATOMOS_PROGRAM",
        "ATOMOS_BUILD_ID",
        "COREDUMP_USER_UNIT",
        "MODULE",
    ] {
        assert!(!said.contains(never), "{never} in\n{said}");
    }
}

#[test]
fn a_module_that_does_not_read_is_not_named_and_its_address_is_the_process_s() {
    let laid = Laid::new();
    laid.stat(0x200, START + 8);
    std::fs::write(
        laid.process().join("maps"),
        format!(
            "{START:x}-{:x} r-xp 0 00:00 1 /usr/lib/libq.so\n",
            START + 16
        ),
    )
    .expect("maps");
    std::fs::write(laid.process().join("cgroup"), "garbled\n").expect("cgroup");
    std::os::unix::fs::symlink("/", laid.process().join("exe")).expect("exe");
    let (_, said) = laid.run(&laid.words(laid.child.id(), laid.handed()), relinquished);
    holds(
        &said,
        &[
            &format!("ATOMOS_CRASH_ADDRESS=0x{:x}\n", START + 8),
            &format!(", at 0x{:x} in no file;", START + 8),
        ],
    );
    for never in ["libq", "COREDUMP_UNIT", "ATOMOS_PROGRAM"] {
        assert!(!said.contains(never), "{never} in\n{said}");
    }
}

#[test]
fn a_crash_in_a_document_or_in_memory_the_kernel_names_says_no_name_of_it() {
    for (permissions, path) in [
        ("r--s", "/home/ada/a letter.txt"),
        ("r-xs", "/memfd:a letter.txt (deleted)"),
        ("r-xs", "/SYSV00000000 (deleted)"),
        ("r-xs", "/dev/dri/renderD128"),
    ] {
        let laid = Laid::new();
        laid.stat(0x200, START + 8);
        std::fs::write(
            laid.process().join("maps"),
            format!(
                "{START:x}-{:x} {permissions} 0 00:00 1 {path}\n",
                START + 16
            ),
        )
        .expect("maps");
        std::fs::create_dir(laid.process().join("map_files")).expect("map_files");
        std::os::unix::fs::symlink(
            std::env::current_exe().expect("the test's program"),
            laid.process()
                .join(format!("map_files/{START:x}-{:x}", START + 16)),
        )
        .expect("the mapped file");
        // A program run from memory the kernel names, as `fexecve(3)` of a
        // `memfd_create(2)` runs one.
        std::os::unix::fs::symlink("/memfd:a letter.txt (deleted)", laid.process().join("exe"))
            .expect("exe");
        let (_, said) = laid.run(&laid.words(laid.child.id(), laid.handed()), relinquished);
        holds(&said, &[&format!(", at 0x{:x} in no file;", START + 8)]);
        for never in [
            "letter",
            "memfd",
            "SYSV",
            "render",
            "MODULE",
            "ATOMOS_PROGRAM",
        ] {
            assert!(!said.contains(never), "{never} for {path} in\n{said}");
        }
    }
}

#[test]
fn a_crash_not_shown_to_be_the_process_s_is_said_by_the_kernel_s_words_and_why() {
    for (laying, why) in [
        (None, "the thread's stat could not be read"),
        (Some("4242 (x) R 1\n"), "fields after its name"),
        (
            Some(
                "1 (x) S 1 2 3 0 -1 4194304 0 0 0 0 1 0 0 0 20 0 1 0 5 6 7 8 9 10 11 12 13 \
                 0\n",
            ),
            "the thread is not dumping its core",
        ),
    ] {
        let laid = Laid::new();
        if let Some(text) = laying {
            let thread = laid.process().join(format!("task/{}", laid.child.id()));
            std::fs::create_dir_all(&thread).expect("the thread");
            std::fs::write(thread.join("stat"), text).expect("stat");
        }
        let (status, said) = laid.run(&laid.words(laid.child.id(), laid.handed()), relinquished);
        assert_eq!(status, 0);
        holds(
            &said,
            &[&format!("COREDUMP_PID={}\n", laid.child.id()), why],
        );
        assert!(!said.contains("ATOMOS_PROGRAM"), "{said}");
    }
}

#[test]
fn a_pidfd_of_another_process_or_none_names_nothing_to_read() {
    let laid = Laid::new();
    laid.crashed();
    let other = laid.child.id() + 1;
    let (_, said) = laid.run(&laid.words(other, laid.handed()), relinquished);
    holds(
        &said,
        &[
            &format!("COREDUMP_PID={other}\n"),
            "ATOMOS_UNREAD=the descriptor the kernel handed over names no process of the \
             crash's ID\n",
        ],
    );
    let (_, said) = laid.run(&laid.words(laid.child.id(), 999_999), relinquished);
    holds(&said, &["names no process of the crash's ID"]);
    // Information of no descriptor at all to read.
    let elsewhere = Roots {
        descriptors: laid.directory.path().join("none"),
        ..laid.roots()
    };
    let status = started(
        &laid.words(laid.child.id(), laid.handed()),
        &elsewhere,
        laid.told(),
        relinquished,
        DEADLINE,
    );
    assert_eq!(status, 0);
    let mut datagram = vec![0_u8; 64 * 1024];
    let length = laid.journal.recv(&mut datagram).expect("said");
    holds(
        &String::from_utf8_lossy(&datagram[..length]),
        &["names no process of the crash's ID"],
    );
}

#[test]
fn a_process_that_ends_while_it_is_read_is_said_by_the_kernel_s_words() {
    let mut laid = Laid::new();
    laid.crashed();
    // Ended, and left unreaped: its ID still its own, its pidfd ready.
    let watched: OwnedFd = pidfd_open(laid.pid(), PidfdFlags::empty()).expect("a pidfd");
    let handed = laid.handed();
    laid.child.kill().expect("killed");
    waitid_pidfd(&watched, WaitIdOptions::EXITED | WaitIdOptions::NOWAIT).expect("ended");
    let (_, said) = laid.run(&laid.words(laid.child.id(), handed), relinquished);
    holds(
        &said,
        &["ATOMOS_UNREAD=the process ended while it was read\n"],
    );
    assert!(!said.contains("ATOMOS_PROGRAM"), "{said}");
}

#[test]
fn a_handler_that_cannot_give_up_root_s_user_and_its_capabilities_parses_nothing() {
    let laid = Laid::new();
    laid.crashed();
    let (_, said) = laid.run(&laid.words(laid.child.id(), laid.handed()), |_, _| {
        Err(Errno::PERM)
    });
    holds(
        &said,
        &[
            "ATOMOS_UNREAD=the handler could not give up root's user and its capabilities, and \
           parsed nothing\n",
        ],
    );
    assert!(!said.contains("ATOMOS_BUILD_ID"), "{said}");
}

#[test]
fn a_handler_without_its_own_account_parses_nothing() {
    // Requirement (crashsecrets, review finding 1): the handler parses
    // what the crashed process's user wrote only as its own account's, and
    // never as root's where that account is missing. Technique: databases
    // without it, or without its group. Oracle: the entry.
    for (file, text) in [
        ("passwd", "root:x:0:0::/root:/bin/sh\n"),
        ("group", "root:x:0:\n"),
    ] {
        let laid = Laid::new();
        laid.crashed();
        std::fs::write(laid.directory.path().join("etc").join(file), text).expect("written");
        let (_, said) = laid.run(&laid.words(laid.child.id(), laid.handed()), relinquished);
        holds(
            &said,
            &[&format!(
                "ATOMOS_UNREAD=the handler's own account, {ACCOUNT}, is not on the machine, and \
                 it parsed nothing\n"
            )],
        );
        assert!(!said.contains("ATOMOS_BUILD_ID"), "{file}: {said}");
    }
    // And none at all.
    let laid = Laid::new();
    laid.crashed();
    std::fs::remove_file(laid.directory.path().join("etc/passwd")).expect("removed");
    let (_, said) = laid.run(&laid.words(laid.child.id(), laid.handed()), relinquished);
    holds(&said, &["is not on the machine"]);
}

#[test]
fn a_process_whose_reading_does_not_end_by_the_deadline_is_said_by_the_kernel_s_words() {
    // Requirement (crashsecrets, review finding 2): a read of a file that
    // never answers -- a hung NFS home, a FUSE daemon -- holds the crashed
    // process and a slot of core_pipe_limit no longer than the deadline.
    // Technique: the program's file a pipe nobody writes, read under a
    // deadline already passed. Oracle: the entry and the status.
    let laid = Laid::new();
    laid.crashed();
    let (never, _open) = std::io::pipe().expect("a pipe");
    let exe = laid.process().join("exe");
    std::fs::remove_file(&exe).expect("removed");
    std::os::unix::fs::symlink(format!("/proc/self/fd/{}", never.as_raw_fd()), &exe).expect("exe");
    let status = started(
        &laid.words(laid.child.id(), laid.handed()),
        &laid.roots(),
        laid.told(),
        relinquished,
        Duration::ZERO,
    );
    assert_eq!(status, 0);
    let mut datagram = vec![0_u8; 64 * 1024];
    let length = laid.journal.recv(&mut datagram).expect("said");
    let said = String::from_utf8_lossy(&datagram[..length]);
    holds(
        &said,
        &[
            &format!("COREDUMP_PID={}\n", laid.child.id()),
            "ATOMOS_UNREAD=the process was not read within 0 s, and is said without it\n",
        ],
    );
    assert!(!said.contains("ATOMOS_PROGRAM"), "{said}");
    drop(never);
}

#[test]
fn words_that_are_no_crash_are_said_as_a_mistake_and_end_it() {
    let laid = Laid::new();
    let (status, said) = laid.run(&["11".to_owned()], relinquished);
    assert_eq!(status, 2);
    holds(
        &said,
        &[
            "PRIORITY=3\n",
            "words that are no crash the kernel said, and says nothing: the handler takes the \
             five words",
        ],
    );
    assert!(!said.contains("MESSAGE_ID"), "{said}");
}

#[test]
fn without_journald_the_crash_goes_to_the_kernel_s_log_and_without_both_the_run_fails() {
    let laid = Laid::new();
    let kernel_log = laid.directory.path().join("kmsg");
    let neither = Told::to(&laid.directory.path().join("none"), &kernel_log, NAME);
    assert_eq!(
        started(
            &laid.words(laid.child.id(), 999_999),
            &laid.roots(),
            neither,
            relinquished,
            DEADLINE
        ),
        1
    );
    std::fs::write(&kernel_log, "").expect("the kernel's log");
    let log_alone = Told::to(&laid.directory.path().join("none"), &kernel_log, NAME);
    assert_eq!(
        started(
            &laid.words(laid.child.id(), 999_999),
            &laid.roots(),
            log_alone,
            relinquished,
            DEADLINE
        ),
        0
    );
    let line = std::fs::read_to_string(&kernel_log).expect("the kernel's log");
    assert!(
        line.starts_with(&format!(
            "<2>atomos-crash-handler: [process-crashed] Process {} (a program) of user 1000",
            laid.child.id()
        )),
        "{line}"
    );
    assert!(
        line.contains("names no process of the crash's ID"),
        "{line}"
    );
}

#[test]
fn the_program_says_its_version() {
    let ran = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-crash-handler"))
        .args(["--version"])
        .output()
        .expect("the program runs");
    assert!(ran.status.success(), "{ran:?}");
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-crash-handler"))
    );
}

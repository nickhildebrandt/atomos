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

mod common;

use std::os::fd::{AsRawFd as _, OwnedFd};

use atomos_crash_handler::ACCOUNT;
use atomos_crash_handler::process::Roots;
use atomos_crash_handler::program::{DEADLINE, NAME, OWN, started};
use atomos_crash_handler::told::Told;
use atomos_syscall::process::{PidfdFlags, pidfd_open, waitid_pidfd};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::WaitIdOptions;

use common::{GROUP, Laid, START, USER, helper, holds, own_build_id, relinquished};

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
        &helper(),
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

/// When the test's stand-in for the giving up of root's user ran, and
/// with what it was asked: what a test of the order reads.
static RELINQUISHED: std::sync::Mutex<Vec<(u32, u32)>> = std::sync::Mutex::new(Vec::new());

#[test]
fn a_hostile_thread_name_or_map_path_is_never_parsed_as_root() {
    // Requirement (crashsecrets2, coretech-r35, the coordinator's condition
    // 1): as root the handler reads only what the kernel writes; a thread's
    // name and a mapped file's path, which the crashed process's user
    // chooses, are parsed only by the confined reading helper, after root's
    // user is given up. Technique: a thread's name and a path that hold the
    // words of a stat line and of a mapping, laid through the test's roots;
    // a stand-in for the giving up that records that it ran, and one that
    // fails. Oracle: given up, the entry says the kernel's fields and the
    // names as names; not given up, it says nothing parsed of them.
    let hostile_name = ") S 1 2 3 0 -1 512 0 0 0 0 1 0 0 0 20 0 1 0 5 6 7 8 9 10 11 12 777777";
    let hostile_path = "/home/ada/) R 5612a0000000-5612a0001000 r-xp 0 00:00 0 /x.so";
    let lay = || {
        let laid = Laid::new();
        laid.crashed();
        let stat = laid
            .process()
            .join(format!("task/{}/stat", laid.child.id()));
        let line = std::fs::read_to_string(&stat).expect("the stat");
        std::fs::write(&stat, line.replacen("a (b)", hostile_name, 1)).expect("the stat");
        let maps = laid.process().join("maps");
        let text = std::fs::read_to_string(&maps).expect("maps");
        let text = text.replacen("/home/ada/a letter.txt", hostile_path, 1);
        std::fs::write(
            &maps,
            format!("7e0000000000-7e0000001000 r--s 0 fd:02 9 {hostile_path}\n{text}"),
        )
        .expect("maps");
        laid
    };
    let laid = lay();
    let recording: atomos_crash_handler::program::Relinquish = |user, group| {
        RELINQUISHED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((user.as_raw(), group.as_raw()));
        relinquished(user, group)
    };
    let (status, said) = laid.run(&laid.words(laid.child.id(), laid.handed()), recording);
    assert_eq!(status, 0);
    assert!(
        RELINQUISHED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&(USER, GROUP)),
        "the stand-in never ran"
    );
    holds(
        &said,
        &[
            "ATOMOS_CRASH_MODULE=libz.so.1\n",
            "ATOMOS_CRASH_ADDRESS=0x40\n",
            &format!("ATOMOS_BUILD_ID={}\n", own_build_id()),
        ],
    );
    for never in ["/home", "777777", ") S 1", ") R", "x.so"] {
        assert!(!said.contains(never), "{never:?} in\n{said}");
    }
    let laid = lay();
    let (_, said) = laid.run(&laid.words(laid.child.id(), laid.handed()), |_, _| {
        Err(Errno::PERM)
    });
    holds(
        &said,
        &["ATOMOS_UNREAD=the handler could not give up root's user, and parsed nothing\n"],
    );
    for never in [
        "ATOMOS_PROGRAM",
        "ATOMOS_BUILD_ID",
        "ATOMOS_CRASH_MODULE",
        "COREDUMP_UNIT",
        "ATOMOS_CRASH_ADDRESS",
    ] {
        assert!(!said.contains(never), "{never} in\n{said}");
    }
}

#[test]
fn a_pattern_that_names_root_s_account_has_the_handler_parse_nothing() {
    // Requirement (crashsecrets, review finding 1): the handler parses what
    // the crashed process's user wrote only as its own account's, and never
    // as root's, whose user or group a pattern written wrong would name.
    // Technique: partitions, root's user, root's group, both. Oracle: the
    // entry, said by the kernel's words.
    for (user, group) in [(0, GROUP), (USER, 0), (0, 0)] {
        let laid = Laid::new();
        laid.crashed();
        let (status, said) = laid.run(
            &laid.words_naming(laid.child.id(), laid.handed(), user, group),
            relinquished,
        );
        assert_eq!(status, 0);
        holds(
            &said,
            &[&format!(
                "ATOMOS_UNREAD=the kernel's pattern names user {user} and group {group} as the \
                 handler's own account, {ACCOUNT}, which is root's, and it parsed nothing\n"
            )],
        );
        assert!(!said.contains("ATOMOS_BUILD_ID"), "{user} {group}: {said}");
    }
}

#[test]
fn a_crash_before_any_service_answers_is_said_whole() {
    // Requirement (decision 0317 as amended 2026-12-27; crashsecrets2,
    // review finding 1): the handler's own account is the kernel's words, so
    // a crash early in a boot or late in a shutdown, with no user database
    // to ask -- none laid here, nor any socket but journald's -- is said
    // with its program, its build and its crash site. Technique: scenario.
    // Oracle: the entry, field by field.
    let laid = Laid::new();
    laid.crashed();
    let services: Vec<_> = std::fs::read_dir(laid.directory.path())
        .expect("the directory")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert!(
        !services.iter().any(|name| name == "userdb"),
        "{services:?}"
    );
    let (status, said) = laid.run(&laid.words(laid.child.id(), laid.handed()), relinquished);
    assert_eq!(status, 0);
    let build_id = own_build_id();
    holds(
        &said,
        &[
            &format!("ATOMOS_BUILD_ID={build_id}\n"),
            "ATOMOS_CRASH_MODULE=libz.so.1\n",
            "ATOMOS_CRASH_ADDRESS=0x40\n",
        ],
    );
    assert!(!said.contains("ATOMOS_UNREAD"), "{said}");
}

#[test]
fn a_program_s_file_that_never_answers_is_never_opened_and_holds_nothing() {
    // Requirement (crashsecrets, review finding 2; crashsecrets2,
    // coretech-r35): an open of a file that never answers -- a pipe nobody
    // writes, as a hung server's file stands for -- holds the crashed
    // process and a slot of core_pipe_limit not at all: root opens only a
    // regular file, told first by a descriptor that opens nothing. Technique:
    // the program's link a pipe nobody writes. Oracle: the entry, said with
    // the crash site and without the program's build.
    let laid = Laid::new();
    laid.crashed();
    let (never, _open) = std::io::pipe().expect("a pipe");
    let exe = laid.process().join("exe");
    std::fs::remove_file(&exe).expect("removed");
    std::os::unix::fs::symlink(format!("/proc/self/fd/{}", never.as_raw_fd()), &exe).expect("exe");
    let (status, said) = laid.run(&laid.words(laid.child.id(), laid.handed()), relinquished);
    assert_eq!(status, 0);
    holds(
        &said,
        &[
            &format!("COREDUMP_PID={}\n", laid.child.id()),
            "ATOMOS_CRASH_MODULE=libz.so.1\n",
        ],
    );
    assert!(!said.contains("ATOMOS_BUILD_ID="), "{said}");
    assert!(!said.contains("ATOMOS_UNREAD"), "{said}");
    drop(never);
}

#[test]
fn a_crash_of_the_handler_s_own_account_starts_no_helper_and_is_said_by_the_kernel_s_words() {
    // Requirement (crashsecrets2, coretech-r35, the coordinator's condition
    // 3): a crash of the reading helper before it confined itself -- a
    // process of the handler's own account -- starts no second helper, so
    // that no crash loops. Technique: the kernel's words of a process of
    // the account, and a reader that is no program, which a start would
    // name. Oracle: the entry's reason.
    let laid = Laid::new();
    laid.crashed();
    let mut words = laid.words(laid.child.id(), laid.handed());
    words[3] = USER.to_string();
    let nowhere = atomos_crash_handler::reading::Reader {
        path: laid.directory.path().join("no reader"),
        arguments: Vec::new(),
    };
    let (status, said) = laid.run_reading(&words, relinquished, &nowhere, DEADLINE);
    assert_eq!(status, 0);
    holds(
        &said,
        &[
            &format!("COREDUMP_UID={USER}\n"),
            &format!("ATOMOS_UNREAD={OWN}\n"),
        ],
    );
    assert!(!said.contains("could not be started"), "{said}");
    assert!(!said.contains("ATOMOS_PROGRAM"), "{said}");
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
             seven words",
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
            &helper(),
            DEADLINE,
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
            &helper(),
            DEADLINE,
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
fn a_crash_is_said_in_one_place_and_its_kernel_log_line_holds_nothing_the_process_held() {
    // Requirement (crashsecrets2, the coordinator's condition of
    // 2026-12-27; D-20261225-0413, roadmap M4.208): where journald takes
    // the crash, the kernel's log holds nothing of it; where it does not,
    // the kernel's log holds it as one line of the same form, with no
    // document's name the process mapped and no name of its thread.
    // Technique: scenario, the same crash told twice. Oracle: the datagram
    // and the kernel's log, line by line.
    let laid = Laid::new();
    laid.crashed();
    let kernel_log = laid.directory.path().join("kmsg");
    std::fs::write(&kernel_log, "").expect("the kernel's log");
    let (status, said) = laid.run(&laid.words(laid.child.id(), laid.handed()), relinquished);
    assert_eq!(status, 0);
    holds(&said, &["MESSAGE_ID=e8f49f592c9c4cb4be4ecc0560ac0900\n"]);
    assert_eq!(
        std::fs::read_to_string(&kernel_log).expect("the kernel's log"),
        ""
    );
    let unheard = Told::to(&laid.directory.path().join("none"), &kernel_log, NAME);
    let status = started(
        &laid.words(laid.child.id(), laid.handed()),
        &laid.roots(),
        unheard,
        relinquished,
        &helper(),
        DEADLINE,
    );
    assert_eq!(status, 0);
    let line = std::fs::read_to_string(&kernel_log).expect("the kernel's log");
    assert_eq!(line.lines().count(), 1, "{line}");
    holds(
        &line,
        &[
            &format!(
                "<2>atomos-crash-handler: [process-crashed] Process {} (",
                laid.child.id()
            ),
            "SIGSEGV",
            "libz.so.1+0x40",
        ],
    );
    for never in ["letter", "/home", "(a (b))", "a (b)"] {
        assert!(!line.contains(never), "{never:?} in\n{line}");
    }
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

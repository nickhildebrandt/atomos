// SPDX-License-Identifier: Apache-2.0

//! `atomos_syscall::io` in a process of its own: what a process was
//! handed at its start taken.
//!
//! The descriptors a child is handed are those of `pidfd_spawn`'s map --
//! copies of the test's, at the numbers the map names, without
//! `FD_CLOEXEC`, as an `execve` leaves them -- and systemd's variables are
//! set as systemd sets them: `LISTEN_PID` by the child itself, through
//! `/bin/sh`'s `$$` and an `exec`, which keeps the ID.

use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;

use atomos_error::said;
use atomos_syscall::io::{FdFlags, Inheritance, fcntl_getfd, fcntl_setfd, take_inherited};
use atomos_syscall::seccomp::{
    Action, Argument, Half, Instruction, SystemCall, seccomp_set_mode_filter,
};
use atomos_syscall::thread::set_no_new_privs;
use atomos_syscall_process::Errno;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_test_harness::Failed;

use crate::{Part, Start, Test, check, ran};

/// A variable the child is not asked to take, which stays.
const UNASKED: &str = "ATOMOS_SYSCALL_TEST_UNASKED";

/// The variable a compositor names its client's connection by.
const WAYLAND_SOCKET: &str = "WAYLAND_SOCKET";

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[
    Test {
        name: "what_systemd_hands_is_taken_once_by_name_and_closed_on_exec",
        body: what_systemd_hands_is_taken_once_by_name_and_closed_on_exec,
    },
    Test {
        name: "a_count_for_another_process_takes_nothing_and_is_removed",
        body: a_count_for_another_process_takes_nothing_and_is_removed,
    },
    Test {
        name: "a_number_not_open_or_the_process_s_own_is_refused_and_nothing_is_taken",
        body: a_number_not_open_or_the_process_s_own_is_refused_and_nothing_is_taken,
    },
    Test {
        name: "a_copy_or_a_lookup_the_kernel_refuses_takes_nothing",
        body: a_copy_or_a_lookup_the_kernel_refuses_takes_nothing,
    },
    Test {
        name: "a_count_that_is_no_number_is_refused_and_one_without_a_count_is_none",
        body: a_count_that_is_no_number_is_refused_and_one_without_a_count_is_none,
    },
    Test {
        name: "names_for_another_count_of_descriptors_are_refused",
        body: names_for_another_count_of_descriptors_are_refused,
    },
    Test {
        name: "a_socket_a_variable_names_is_taken_and_the_variable_removed",
        body: a_socket_a_variable_names_is_taken_and_the_variable_removed,
    },
    Test {
        name: "a_variable_that_names_no_socket_or_no_number_is_refused",
        body: a_variable_that_names_no_socket_or_no_number_is_refused,
    },
    Test {
        name: "a_number_named_twice_is_refused",
        body: a_number_named_twice_is_refused,
    },
    Test {
        name: "a_process_running_a_second_thread_takes_nothing",
        body: a_process_running_a_second_thread_takes_nothing,
    },
    Test {
        name: "a_descriptor_made_after_the_start_at_a_number_named_is_refused",
        body: a_descriptor_made_after_the_start_at_a_number_named_is_refused,
    },
    Test {
        name: "a_count_beyond_the_record_or_a_status_that_cannot_be_read_takes_nothing",
        body: a_count_beyond_the_record_or_a_status_that_cannot_be_read_takes_nothing,
    },
    Test {
        name: "a_refused_take_leaves_no_variable_and_a_program_started_after_it_no_descriptor",
        body: a_refused_take_leaves_no_variable_and_a_program_started_after_it_no_descriptor,
    },
];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[
    Part {
        name: "systemd_taken",
        run: systemd_taken,
    },
    Part {
        name: "nothing_for_another_process",
        run: nothing_for_another_process,
    },
    Part {
        name: "closed_refused",
        run: closed_refused,
    },
    Part {
        name: "count_beyond_refused",
        run: count_beyond_refused,
    },
    Part {
        name: "none_counted",
        run: none_counted,
    },
    Part {
        name: "uncopied_refused",
        run: uncopied_refused,
    },
    Part {
        name: "uncopied_named_refused",
        run: uncopied_named_refused,
    },
    Part {
        name: "unlooked_refused",
        run: unlooked_refused,
    },
    Part {
        name: "no_count_refused",
        run: no_count_refused,
    },
    Part {
        name: "none_for_this_process",
        run: none_for_this_process,
    },
    Part {
        name: "own_refused",
        run: own_refused,
    },
    Part {
        name: "names_refused",
        run: names_refused,
    },
    Part {
        name: "socket_taken",
        run: socket_taken,
    },
    Part {
        name: "no_socket_refused",
        run: no_socket_refused,
    },
    Part {
        name: "no_number_refused",
        run: no_number_refused,
    },
    Part {
        name: "twice_refused",
        run: twice_refused,
    },
    Part {
        name: "threads_refused",
        run: threads_refused,
    },
    Part {
        name: "made_after_start_refused",
        run: made_after_start_refused,
    },
    Part {
        name: "beyond_the_record_refused",
        run: beyond_the_record_refused,
    },
    Part {
        name: "unstated_refused",
        run: unstated_refused,
    },
    Part {
        name: "refused_then_started",
        run: refused_then_started,
    },
    Part {
        name: "started_after_refusal",
        run: started_after_refusal,
    },
];

/// The inode of the file descriptor `number` of this process is open on,
/// as `/proc` says.
fn inode_of(number: i32) -> Option<u64> {
    std::fs::metadata(format!("/proc/self/fd/{number}"))
        .ok()
        .map(|found| found.ino())
}

/// Whether descriptor `number` of this process is open, as `/proc` says.
fn open(number: i32) -> bool {
    std::path::Path::new(&format!("/proc/self/fd/{number}")).exists()
}

/// Whether descriptor `number` is close-on-exec, as `/proc`'s `fdinfo`
/// says: its `flags` line, in octal, holds `O_CLOEXEC`.
fn close_on_exec(number: i32) -> Result<bool, String> {
    let information = std::fs::read_to_string(format!("/proc/self/fdinfo/{number}"))
        .map_err(|error| format!("descriptor {number}'s information: {}", said(&error)))?;
    let flags = information
        .lines()
        .find_map(|line| line.strip_prefix("flags:"))
        .and_then(|flags| u32::from_str_radix(flags.trim(), 8).ok())
        .ok_or_else(|| format!("descriptor {number} has no flags: {information}"))?;
    Ok(flags & libc::O_CLOEXEC.cast_unsigned() != 0)
}

/// Two files of the test's, each a fresh one, handed at 3 and 4.
fn two_files() -> Result<(std::fs::File, std::fs::File), Failed> {
    Ok((
        tempfile::tempfile().map_err(|error| said(&error))?,
        tempfile::tempfile().map_err(|error| said(&error))?,
    ))
}

/// Technique: state transition (handed, taken, taken again); oracle:
/// `sd_listen_fds_with_names(3)` -- `LISTEN_FDS` descriptors from 3 on,
/// named by `LISTEN_FDNAMES` in order, the variables unset -- and the
/// function's contract: a close-on-exec copy of each taken, the number
/// handed closed, taken once.
///
/// Verifies: SC-11, SC-20, SC-21
fn what_systemd_hands_is_taken_once_by_name_and_closed_on_exec() -> Result<(), Failed> {
    let (first, second) = two_files()?;
    let mut start = Start::bare()
        .with(first.as_fd(), 3)
        .with(second.as_fd(), 4)
        .set("LISTEN_FDS", "2")
        .set("LISTEN_FDNAMES", "model:journal");
    start.as_systemd_starts = true;
    ran("systemd_taken", start)?.passed()
}

fn systemd_taken() -> Result<(), String> {
    let inodes = (inode_of(3), inode_of(4));
    let mut inherited = take_inherited(&[]).map_err(|error| said(&error))?;
    let listening = inherited.listening();
    let names: Vec<&str> = listening.iter().map(|(name, _)| name.as_str()).collect();
    check(names == ["model", "journal"], || format!("named {names:?}"))?;
    let copied: Vec<Option<u64>> = listening
        .iter()
        .map(|(_, file)| inode_of(file.as_raw_fd()))
        .collect();
    check(copied == [inodes.0, inodes.1], || {
        format!("copies of other files: {copied:?}")
    })?;
    check(!open(3) && !open(4), || {
        "a number handed is still open".to_owned()
    })?;
    for (_, file) in &listening {
        check(
            fcntl_getfd(file).is_ok_and(|flags| flags.contains(FdFlags::CLOEXEC)),
            || format!("{} is not close-on-exec", file.as_raw_fd()),
        )?;
    }
    for variable in ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"] {
        check(std::env::var_os(variable).is_none(), || {
            format!("{variable} is still set")
        })?;
    }
    check(inherited.listening().is_empty(), || {
        "taken twice".to_owned()
    })?;
    check(
        matches!(take_inherited(&[]), Err(Inheritance::Taken)),
        || "a second taking was not refused".to_owned(),
    )
}

/// Technique: partition (a `LISTEN_PID` of another process); oracle:
/// `sd_listen_fds(3)` -- the descriptors are not this process's, and the
/// variables are unset all the same.
fn a_count_for_another_process_takes_nothing_and_is_removed() -> Result<(), Failed> {
    let (first, _) = two_files()?;
    let start = Start::bare()
        .with(first.as_fd(), 3)
        .set("LISTEN_PID", "1")
        .set("LISTEN_FDS", "1");
    ran("nothing_for_another_process", start)?.passed()
}

fn nothing_for_another_process() -> Result<(), String> {
    let mut inherited = take_inherited(&[]).map_err(|error| said(&error))?;
    check(inherited.listening().is_empty(), || {
        "something taken".to_owned()
    })?;
    check(std::env::var_os("LISTEN_FDS").is_none(), || {
        "LISTEN_FDS is still set".to_owned()
    })?;
    // Not taken, so not marked: as it was handed.
    check(!close_on_exec(3)?, || "3 was marked".to_owned())
}

/// Technique: partition (a number not open; a count beyond any table of
/// descriptors -- the highest `LISTEN_FDS` can say; a number the process
/// made itself); oracle: the precondition SC-11 -- a number is taken only
/// where it is open and not close-on-exec -- and the contract that a
/// refusal takes nothing, marks close-on-exec what was handed and removes
/// the variables.
///
/// Verifies: SC-11, SC-16
fn a_number_not_open_or_the_process_s_own_is_refused_and_nothing_is_taken() -> Result<(), Failed> {
    let (first, _) = two_files()?;
    let mut start = Start::bare().with(first.as_fd(), 3).set("LISTEN_FDS", "2");
    start.as_systemd_starts = true;
    ran("closed_refused", start)?.passed()?;
    let mut start = Start::bare()
        .with(first.as_fd(), 3)
        .set("LISTEN_FDS", "2147483644");
    start.as_systemd_starts = true;
    ran("count_beyond_refused", start)?.passed()?;
    let mut start = Start::bare().set("LISTEN_FDS", "1");
    start.as_systemd_starts = true;
    ran("own_refused", start)?.passed()
}

fn closed_refused() -> Result<(), String> {
    let refused = take_inherited(&[]);
    check(
        matches!(refused, Err(Inheritance::Closed { number: 4 })),
        || format!("{refused:?}"),
    )?;
    check(std::env::var_os("LISTEN_FDS").is_none(), || {
        "LISTEN_FDS is still set".to_owned()
    })?;
    check(open(3) && close_on_exec(3)?, || {
        "3 was not marked".to_owned()
    })
}

fn count_beyond_refused() -> Result<(), String> {
    // 3 + 2147483644 - 1, the highest number an i32 holds but one: refused
    // by its own lookup, before a name is made for each of the count.
    let refused = take_inherited(&[]);
    check(
        matches!(
            refused,
            Err(Inheritance::Closed {
                number: 2_147_483_646
            })
        ),
        || format!("{refused:?}"),
    )?;
    // Beyond the record's room: marked all the same.
    check(open(3) && close_on_exec(3)?, || {
        "3 was not marked".to_owned()
    })
}

fn own_refused() -> Result<(), String> {
    // The process's own file, close-on-exec as the standard library makes
    // every one, at the number systemd's count names.
    let own = tempfile::tempfile().map_err(|error| said(&error))?;
    check(own.as_raw_fd() == 3, || {
        format!("made at {}", own.as_raw_fd())
    })?;
    let refused = take_inherited(&[]);
    check(
        matches!(refused, Err(Inheritance::Own { number: 3 })),
        || format!("{refused:?}"),
    )
}

/// Technique: boundary (one name for two descriptors; an empty name for
/// none); oracle: `sd_listen_fds_with_names(3)`, which refuses names that
/// do not match the count, and answers a count of nought with none whatever
/// the names say.
fn names_for_another_count_of_descriptors_are_refused() -> Result<(), Failed> {
    let (first, second) = two_files()?;
    let mut start = Start::bare()
        .with(first.as_fd(), 3)
        .with(second.as_fd(), 4)
        .set("LISTEN_FDS", "2")
        .set("LISTEN_FDNAMES", "model");
    start.as_systemd_starts = true;
    ran("names_refused", start)?.passed()?;
    let mut start = Start::bare()
        .set("LISTEN_FDS", "0")
        .set("LISTEN_FDNAMES", "");
    start.as_systemd_starts = true;
    ran("none_counted", start)?.passed()
}

fn names_refused() -> Result<(), String> {
    let refused = take_inherited(&[]);
    check(
        matches!(refused, Err(Inheritance::Names { names: 1, count: 2 })),
        || format!("{refused:?}"),
    )
}

fn none_counted() -> Result<(), String> {
    let mut inherited = take_inherited(&[]).map_err(|error| said(&error))?;
    check(inherited.listening().is_empty(), || {
        "something taken".to_owned()
    })?;
    check(std::env::var_os("LISTEN_FDNAMES").is_none(), || {
        "LISTEN_FDNAMES is still set".to_owned()
    })
}

/// Technique: fault injection (the process's table of descriptors full
/// for a second copy, systemd's or a named socket's; the lookup of a number refused by a seccomp filter of
/// the child's own); oracle: fcntl(2) -- `F_DUPFD_CLOEXEC` answers `EMFILE`
/// at `RLIMIT_NOFILE` -- seccomp(2)'s `SECCOMP_RET_ERRNO`, and the
/// contract that a refusal takes nothing: no copy left, every number open
/// and marked close-on-exec where it could be, the variables removed.
fn a_copy_or_a_lookup_the_kernel_refuses_takes_nothing() -> Result<(), Failed> {
    let (first, second) = two_files()?;
    let mut start = Start::bare()
        .with(first.as_fd(), 3)
        .with(second.as_fd(), 4)
        .set("LISTEN_FDS", "2");
    start.as_systemd_starts = true;
    ran("uncopied_refused", start)?.passed()?;
    // systemd's copied, then the named socket refused its copy.
    let (_ours, theirs) = pair()?;
    let mut start = Start::bare()
        .with(first.as_fd(), 3)
        .with(theirs.as_fd(), 4)
        .set("LISTEN_FDS", "1")
        .set(WAYLAND_SOCKET, "4");
    start.as_systemd_starts = true;
    ran("uncopied_named_refused", start)?.passed()?;
    let mut start = Start::bare().with(first.as_fd(), 3).set("LISTEN_FDS", "1");
    start.as_systemd_starts = true;
    ran("unlooked_refused", start)?.passed()
}

/// That nothing was taken: `numbers` open and marked close-on-exec,
/// nothing above them, and `LISTEN_FDS` removed.
fn nothing_taken(numbers: &[i32]) -> Result<(), String> {
    for &number in numbers {
        check(open(number), || format!("{number} was closed"))?;
        check(close_on_exec(number)?, || {
            format!("{number} was not marked")
        })?;
    }
    let above = numbers.iter().max().map_or(3, |highest| highest + 1);
    check(!open(above), || format!("a copy is left at {above}"))?;
    check(std::env::var_os("LISTEN_FDS").is_none(), || {
        "LISTEN_FDS is still set".to_owned()
    })
}

/// The process's table of descriptors held to 0 to 5: with 0 to 4 open,
/// room for one copy, at 5.
fn room_for_one() -> Result<(), String> {
    let limit = getrlimit(Resource::Nofile).map_err(|error| said(&error))?;
    let lowered = Rlimit {
        current: Some(6),
        maximum: limit.maximum,
    };
    setrlimit(Resource::Nofile, lowered).map_err(|error| format!("lowered: {}", said(&error)))
}

fn uncopied_refused() -> Result<(), String> {
    room_for_one()?;
    let refused = take_inherited(&[]);
    check(
        matches!(
            refused,
            Err(Inheritance::Call {
                number: 4,
                source: Errno::MFILE
            })
        ),
        || format!("{refused:?}"),
    )?;
    nothing_taken(&[3, 4])
}

fn uncopied_named_refused() -> Result<(), String> {
    room_for_one()?;
    let refused = take_inherited(&[WAYLAND_SOCKET]);
    check(
        matches!(
            refused,
            Err(Inheritance::Call {
                number: 4,
                source: Errno::MFILE
            })
        ),
        || format!("{refused:?}"),
    )?;
    check(std::env::var_os(WAYLAND_SOCKET).is_none(), || {
        "the variable is still set".to_owned()
    })?;
    nothing_taken(&[3, 4])
}

fn unlooked_refused() -> Result<(), String> {
    // fcntl(2) of descriptor 3 alone answered ENOSYS, every other call run.
    let fcntl = "fcntl"
        .parse::<SystemCall>()
        .map_err(|error| said(&error))?;
    let filter = [
        Instruction::load_system_call(),
        Instruction::jump_if_equal(fcntl.number(), 0, 3),
        Instruction::load_argument(Argument::First, Half::Low),
        Instruction::jump_if_equal(3, 0, 1),
        Instruction::give(Action::Unsupported),
        Instruction::give(Action::Allow),
    ];
    set_no_new_privs(true).map_err(|error| format!("no_new_privs: {}", said(&error)))?;
    seccomp_set_mode_filter(&filter).map_err(|error| format!("the filter: {}", said(&error)))?;
    let refused = take_inherited(&[]);
    check(
        matches!(
            refused,
            Err(Inheritance::Call {
                number: 3,
                source: Errno::NOSYS
            })
        ),
        || format!("{refused:?}"),
    )?;
    // Its flags cannot be read, so it is left unmarked; the variables go.
    check(open(3), || "3 was closed".to_owned())?;
    check(std::env::var_os("LISTEN_FDS").is_none(), || {
        "LISTEN_FDS is still set".to_owned()
    })
}

/// Technique: partition (a count that is no number; this process named
/// with no count); oracle: `sd_listen_fds(3)` -- `LISTEN_FDS` a decimal
/// count, and none handed without it.
fn a_count_that_is_no_number_is_refused_and_one_without_a_count_is_none() -> Result<(), Failed> {
    let mut start = Start::bare().set("LISTEN_FDS", "one");
    start.as_systemd_starts = true;
    ran("no_count_refused", start)?.passed()?;
    let mut start = Start::bare().set("LISTEN_FDNAMES", "model");
    start.as_systemd_starts = true;
    ran("none_for_this_process", start)?.passed()
}

fn no_count_refused() -> Result<(), String> {
    let refused = take_inherited(&[]);
    check(
        matches!(
            &refused,
            Err(Inheritance::Number { variable: "LISTEN_FDS", value }) if value == "one"
        ),
        || format!("{refused:?}"),
    )
}

fn none_for_this_process() -> Result<(), String> {
    let mut inherited = take_inherited(&[]).map_err(|error| said(&error))?;
    check(inherited.listening().is_empty(), || {
        "something taken".to_owned()
    })?;
    check(std::env::var_os("LISTEN_PID").is_none(), || {
        "LISTEN_PID is still set".to_owned()
    })
}

/// One end of a connected pair of Unix sockets, and the other.
fn pair() -> Result<(UnixStream, UnixStream), Failed> {
    UnixStream::pair().map_err(|error| Failed::from(said(&error)))
}

/// Technique: state transition (named, taken, the variable gone); oracle:
/// the function's contract and the Wayland client library's handling of
/// `WAYLAND_SOCKET` it mirrors (`wl_display_connect(3)`: the descriptor is
/// made close-on-exec and the variable unset) -- shown by a byte the child
/// writes on what it took arriving at the test's end.
///
/// Verifies: SC-11, SC-20, SC-21
fn a_socket_a_variable_names_is_taken_and_the_variable_removed() -> Result<(), Failed> {
    let (ours, theirs) = pair()?;
    let start = Start::bare()
        .with(theirs.as_fd(), 7)
        .set(WAYLAND_SOCKET, "7")
        .set(UNASKED, "8");
    ran("socket_taken", start)?.passed()?;
    drop(theirs);
    let mut heard = Vec::new();
    (&ours)
        .read_to_end(&mut heard)
        .map_err(|error| said(&error))?;
    assert_eq!(heard, b"w");
    Ok(())
}

fn socket_taken() -> Result<(), String> {
    let mut inherited = take_inherited(&[WAYLAND_SOCKET]).map_err(|error| said(&error))?;
    let socket = inherited.named(WAYLAND_SOCKET).ok_or("none taken")?;
    check(close_on_exec(socket.as_raw_fd())?, || {
        "the socket taken is not close-on-exec".to_owned()
    })?;
    check(!open(7), || {
        "7, the number handed, is still open".to_owned()
    })?;
    check(inherited.named(WAYLAND_SOCKET).is_none(), || {
        "taken twice".to_owned()
    })?;
    check(std::env::var_os(WAYLAND_SOCKET).is_none(), || {
        "the variable is still set".to_owned()
    })?;
    check(std::env::var_os(UNASKED).is_some(), || {
        "a variable not asked for was removed".to_owned()
    })?;
    UnixStream::from(socket)
        .write_all(b"w")
        .map_err(|error| said(&error))
}

/// Technique: partition (a pipe, a name, a standard stream's number);
/// oracle: the function's contract -- a variable names a socket at a
/// number above the standard streams -- and that a refusal removes the
/// variable as a take does, and marks close-on-exec what it handed.
fn a_variable_that_names_no_socket_or_no_number_is_refused() -> Result<(), Failed> {
    let (reader, _writer) = std::io::pipe().map_err(|error| said(&error))?;
    let start = Start::bare()
        .with(reader.as_fd(), 7)
        .set(WAYLAND_SOCKET, "7");
    ran("no_socket_refused", start)?.passed()?;
    for value in ["wayland-0", "2", "-1", ""] {
        let start = Start::bare().set(WAYLAND_SOCKET, value);
        ran("no_number_refused", start)?.passed()?;
    }
    Ok(())
}

fn no_socket_refused() -> Result<(), String> {
    let refused = take_inherited(&[WAYLAND_SOCKET]);
    check(
        matches!(
            refused,
            Err(Inheritance::NoSocket {
                variable: WAYLAND_SOCKET,
                number: 7
            })
        ),
        || format!("{refused:?}"),
    )?;
    check(open(7) && close_on_exec(7)?, || {
        "7 was not marked".to_owned()
    })
}

fn no_number_refused() -> Result<(), String> {
    let value = std::env::var(WAYLAND_SOCKET).map_err(|error| said(&error))?;
    let refused = take_inherited(&[WAYLAND_SOCKET]);
    check(
        matches!(&refused, Err(Inheritance::Number { variable: WAYLAND_SOCKET, value: said }) if *said == value),
        || format!("{refused:?}"),
    )?;
    check(std::env::var_os(WAYLAND_SOCKET).is_none(), || {
        "the variable is still set".to_owned()
    })
}

/// Technique: boundary (systemd's count and a variable meet at 3);
/// oracle: the function's contract that no number is owned twice.
fn a_number_named_twice_is_refused() -> Result<(), Failed> {
    let (_ours, theirs) = pair()?;
    let mut start = Start::bare()
        .with(theirs.as_fd(), 3)
        .set("LISTEN_FDS", "1")
        .set(WAYLAND_SOCKET, "3");
    start.as_systemd_starts = true;
    ran("twice_refused", start)?.passed()
}

fn twice_refused() -> Result<(), String> {
    let refused = take_inherited(&[WAYLAND_SOCKET]);
    check(
        matches!(refused, Err(Inheritance::Twice { number: 3 })),
        || format!("{refused:?}"),
    )
}

/// Technique: state transition (a second thread started, as a library
/// starts one); oracle: SC-11 and SC-20 as worded -- the taking is made on
/// the process's one thread or not at all, the environment untouched --
/// the case archreview-r20 H-2 found, where code beside the call could own
/// what the environment names.
///
/// Verifies: SC-11, SC-20
fn a_process_running_a_second_thread_takes_nothing() -> Result<(), Failed> {
    let (_ours, theirs) = pair()?;
    let start = Start::bare()
        .with(theirs.as_fd(), 7)
        .set(WAYLAND_SOCKET, "7");
    ran("threads_refused", start)?.passed()
}

fn threads_refused() -> Result<(), String> {
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let library = std::thread::spawn(move || stopped.recv());
    let refused = take_inherited(&[WAYLAND_SOCKET]);
    let held = check(
        matches!(refused, Err(Inheritance::Threads { count: 2 })),
        || format!("{refused:?}"),
    )
    .and_then(|()| {
        check(std::env::var_os(WAYLAND_SOCKET).is_some(), || {
            "the variable was removed".to_owned()
        })
    })
    .and_then(|()| close_on_exec(7).map(|marked| !marked))
    .and_then(|unmarked| check(unmarked, || "7 was marked".to_owned()));
    drop(stop);
    let _ = library.join();
    held
}

/// Technique: state transition (the child, on its one thread, makes a
/// socket after its start at the number the environment names -- for a
/// variable, and for systemd's count -- and clears its `FD_CLOEXEC`, as a
/// C library's constructor or a library in `main` may); oracle: SC-11 and
/// SC-21 as worded -- a number is taken only where the record of the
/// program's start holds it --, the case archreview-r20 R20-3's brief named
/// as its test (2), which every other check of the call passes: one
/// thread, the number named, open, not close-on-exec, a socket.
///
/// Verifies: SC-11, SC-21
fn a_descriptor_made_after_the_start_at_a_number_named_is_refused() -> Result<(), Failed> {
    ran(
        "made_after_start_refused",
        Start::bare().set(WAYLAND_SOCKET, "3"),
    )?
    .passed()?;
    let mut start = Start::bare().set("LISTEN_FDS", "1");
    start.as_systemd_starts = true;
    ran("made_after_start_refused", start)?.passed()
}

fn made_after_start_refused() -> Result<(), String> {
    let (made, _peer) = UnixStream::pair().map_err(|error| said(&error))?;
    check(made.as_raw_fd() == 3, || {
        format!("made at {}", made.as_raw_fd())
    })?;
    fcntl_setfd(&made, FdFlags::empty()).map_err(|error| said(&error))?;
    check(!close_on_exec(3)?, || "3 is still close-on-exec".to_owned())?;
    let refused = take_inherited(&[WAYLAND_SOCKET]);
    check(
        matches!(refused, Err(Inheritance::Unrecorded { number: 3 })),
        || format!("{refused:?}"),
    )?;
    // Not handed, so not marked; the variables go.
    check(!close_on_exec(3)?, || "3 was marked".to_owned())?;
    check(
        std::env::var_os(WAYLAND_SOCKET).is_none() && std::env::var_os("LISTEN_FDS").is_none(),
        || "a variable is still set".to_owned(),
    )
}

/// Technique: boundary (systemd's count one past the record's 64, its
/// highest number open) and fault injection (the descriptor's status
/// refused by a seccomp filter of the child's own); oracle: SC-21 as
/// worded -- a number is handed only where the record of the start holds
/// it on the file it is open on now: a count the record had no room for
/// is said so, and a file whose status cannot be read is not one it holds.
///
/// Verifies: SC-11, SC-21
fn a_count_beyond_the_record_or_a_status_that_cannot_be_read_takes_nothing() -> Result<(), Failed> {
    let (first, _) = two_files()?;
    let mut start = Start::bare()
        .with(first.as_fd(), 67)
        .set("LISTEN_FDS", "65");
    start.as_systemd_starts = true;
    ran("beyond_the_record_refused", start)?.passed()?;
    let (_ours, theirs) = pair()?;
    let start = Start::bare()
        .with(theirs.as_fd(), 3)
        .set(WAYLAND_SOCKET, "3");
    ran("unstated_refused", start)?.passed()
}

fn beyond_the_record_refused() -> Result<(), String> {
    let refused = take_inherited(&[]);
    check(
        matches!(
            refused,
            Err(Inheritance::Overflowed {
                number: 67,
                capacity: 64
            })
        ),
        || format!("{refused:?}"),
    )?;
    // Beyond the record's room: marked all the same.
    check(open(67) && close_on_exec(67)?, || {
        "67 was not marked".to_owned()
    })
}

fn unstated_refused() -> Result<(), String> {
    // fstat(2), as glibc makes it (`newfstatat` with an empty path) or as
    // the kernel names it, answered ENOSYS; every other call run.
    let number = |name: &str| {
        name.parse::<SystemCall>()
            .map(SystemCall::number)
            .map_err(|error| said(&error))
    };
    let filter = [
        Instruction::load_system_call(),
        Instruction::jump_if_equal(number("fstat")?, 2, 0),
        Instruction::jump_if_equal(number("newfstatat")?, 1, 0),
        Instruction::give(Action::Allow),
        Instruction::give(Action::Unsupported),
    ];
    set_no_new_privs(true).map_err(|error| format!("no_new_privs: {}", said(&error)))?;
    seccomp_set_mode_filter(&filter).map_err(|error| format!("the filter: {}", said(&error)))?;
    let refused = take_inherited(&[WAYLAND_SOCKET]);
    check(
        matches!(refused, Err(Inheritance::Unrecorded { number: 3 })),
        || format!("{refused:?}"),
    )?;
    check(open(3), || "3 was closed".to_owned())?;
    check(std::env::var_os(WAYLAND_SOCKET).is_none(), || {
        "the variable is still set".to_owned()
    })
}

/// The variable a test names the numbers it hands its child by, which the
/// child hands on to the program it starts.
const HANDED: &str = "ATOMOS_SYSCALL_TEST_HANDED";

/// The variables of a hand-over: systemd's, and the one a compositor names
/// its client's connection by.
const HAND_OVER: [&str; 4] = ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", WAYLAND_SOCKET];

/// Technique: partition (a number systemd's count names that is not open; a
/// count past any table of descriptors; names for another count, beside a
/// socket a variable names), each refused on the child's one thread;
/// oracle: `sd_listen_fds(3)` with `unset_environment` -- the variables are
/// unset whether the call succeeds or not -- and the function's contract
/// that a refusal marks each descriptor handed close-on-exec: after the
/// refusal no variable of the hand-over is set, each descriptor handed is
/// open and close-on-exec, and a program the child starts finds neither.
///
/// Verifies: SC-11, SC-20
fn a_refused_take_leaves_no_variable_and_a_program_started_after_it_no_descriptor()
-> Result<(), Failed> {
    let (first, second) = two_files()?;
    let mut start = Start::bare()
        .with(first.as_fd(), 3)
        .set("LISTEN_FDS", "2")
        .set(HANDED, "3");
    start.as_systemd_starts = true;
    ran("refused_then_started", start)?.passed()?;
    let mut start = Start::bare()
        .with(first.as_fd(), 3)
        .set("LISTEN_FDS", "2147483644")
        .set(HANDED, "3");
    start.as_systemd_starts = true;
    ran("refused_then_started", start)?.passed()?;
    let (_ours, theirs) = pair()?;
    let mut start = Start::bare()
        .with(first.as_fd(), 3)
        .with(second.as_fd(), 4)
        .with(theirs.as_fd(), 5)
        .set("LISTEN_FDS", "2")
        .set("LISTEN_FDNAMES", "model")
        .set(WAYLAND_SOCKET, "5")
        .set(HANDED, "3,4,5");
    start.as_systemd_starts = true;
    ran("refused_then_started", start)?.passed()
}

/// The numbers the test named by [`HANDED`].
fn handed_numbers() -> Result<Vec<i32>, String> {
    let named = std::env::var(HANDED).map_err(|error| format!("{HANDED}: {}", said(&error)))?;
    named
        .split(',')
        .map(|number| {
            number
                .parse()
                .map_err(|error| format!("{HANDED}={named}: {}", said(&error)))
        })
        .collect()
}

/// Each variable of [`HAND_OVER`] the environment still has, said.
fn still_set() -> Vec<String> {
    HAND_OVER
        .iter()
        .filter(|variable| std::env::var(variable) != Err(std::env::VarError::NotPresent))
        .map(|variable| format!("{variable} is still set"))
        .collect()
}

fn refused_then_started() -> Result<(), String> {
    let numbers = handed_numbers()?;
    let refused = take_inherited(&[WAYLAND_SOCKET]);
    check(
        matches!(
            refused,
            Err(Inheritance::Closed { .. } | Inheritance::Names { .. })
        ),
        || format!("{refused:?}"),
    )?;
    let mut found = still_set();
    for &number in &numbers {
        if !open(number) {
            found.push(format!("{number} was closed"));
        } else if !close_on_exec(number)? {
            found.push(format!("{number} was not marked"));
        }
    }
    // This program again, as a process starts one: every descriptor that is
    // not close-on-exec handed on, and the environment as it is now.
    let program =
        std::env::current_exe().map_err(|error| format!("the test's program: {}", said(&error)))?;
    let started = atomos_testkit::run::command(program)
        .args([crate::CHILD, "started_after_refusal"])
        .output()
        .map_err(|error| format!("the program it starts: {}", said(&error)))?;
    if !started.status.success() {
        found.push(format!(
            "the program it started ended {}: {}",
            started.status,
            String::from_utf8_lossy(&started.stderr).trim_end()
        ));
    }
    check(found.is_empty(), || found.join("; "))
}

fn started_after_refusal() -> Result<(), String> {
    let mut found = still_set();
    found.extend(
        handed_numbers()?
            .into_iter()
            .filter(|&number| open(number))
            .map(|number| format!("{number} was handed on")),
    );
    check(found.is_empty(), || found.join("; "))
}

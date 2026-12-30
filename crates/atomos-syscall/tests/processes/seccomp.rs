// SPDX-License-Identifier: MIT OR Apache-2.0

//! `atomos_syscall::seccomp` in a process of its own: a filter that ends
//! the process for a call, installed in a child, which the call then ends;
//! and a call the filter answers as one the kernel lacks, handed on as it
//! is, no other call made in its place.

use atomos_error::said;
use atomos_syscall::fs::{AtFlags, CWD, Mode, fchmodat2};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::seccomp::{
    Action, Argument, Half, Instruction, SystemCall, seccomp_set_mode_filter,
};
use atomos_syscall::thread::set_no_new_privs;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_test_harness::Failed;

use crate::{Part, Start, Test, ran};

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[
    Test {
        name: "a_refused_call_ends_the_process_and_an_allowed_one_runs",
        body: a_refused_call_ends_the_process_and_an_allowed_one_runs,
    },
    Test {
        name: "a_kernel_without_fchmodat2_is_said_and_no_other_way_is_tried",
        body: a_kernel_without_fchmodat2_is_said_and_no_other_way_is_tried,
    },
];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[
    Part {
        name: "refused_call",
        run: refused_call,
    },
    Part {
        name: "fchmodat2_unsupported",
        run: fchmodat2_unsupported,
    },
];

/// A filter that answers `matched` for `call` and lets every other run.
pub(crate) fn answering(call: &str, matched: Action) -> Result<[Instruction; 4], String> {
    let call = call.parse::<SystemCall>().map_err(|error| said(&error))?;
    Ok([
        Instruction::load_system_call(),
        Instruction::jump_if_equal(call.number(), 0, 1),
        Instruction::give(matched),
        Instruction::give(Action::Allow),
    ])
}

/// Technique: partition (a call the filter kills for, one it allows);
/// oracle: seccomp(2) -- `SECCOMP_RET_KILL_PROCESS` ends the whole process
/// as though by `SIGSYS`, and a filter installed without `TSYNC` binds the
/// thread that installed it alone.
///
/// Verifies: SC-12
fn a_refused_call_ends_the_process_and_an_allowed_one_runs() -> Result<(), Failed> {
    let ended = ran("refused_call", Start::bare())?;
    // `SIGSYS` dumps the process's memory by default, where the machine's
    // limit and `core_pattern` let it: either end is the signal's.
    assert!(
        matches!(
            ended.status,
            ChildStatus::Killed(Signal::SYS) | ChildStatus::Dumped(Signal::SYS)
        ),
        "{:?}: {}",
        ended.status,
        ended.said
    );
    // A filter of this thread alone, which lets everything it makes run.
    let filter = answering("getppid", Action::Allow)?;
    let allowed = std::thread::spawn(move || {
        set_no_new_privs(true).and_then(|()| {
            seccomp_set_mode_filter(&filter).map(|()| std::os::unix::process::parent_id())
        })
    })
    .join()
    .map_err(|_| "the thread did not end")?;
    assert_eq!(allowed, Ok(std::os::unix::process::parent_id()));
    Ok(())
}

/// A filter that answers `fchmodat2` as a kernel without it does
/// ([`Action::Unsupported`], `ENOSYS`), ends the process for each step a C
/// library's `fchmodat` takes in its place -- the descriptor of the file
/// opened `O_PATH` (`openat`), and its bits changed through `/proc` by
/// `fchmodat` or `chmod` -- and lets every other call run: an instrumented
/// build's writing of its profile at the end among them, which opens
/// without `O_PATH`.
fn without_fchmodat2() -> Result<[Instruction; 11], String> {
    let number = |call: &str| {
        call.parse::<SystemCall>()
            .map(SystemCall::number)
            .map_err(|error| said(&error))
    };
    let path = libc::O_PATH.cast_unsigned();
    Ok([
        Instruction::load_system_call(),
        Instruction::jump_if_equal(number("fchmodat2")?, 0, 1),
        Instruction::give(Action::Unsupported),
        Instruction::jump_if_equal(number("fchmodat")?, 6, 0),
        Instruction::jump_if_equal(number("chmod")?, 5, 0),
        Instruction::jump_if_equal(number("openat")?, 0, 3),
        Instruction::load_argument(Argument::Third, Half::Low),
        Instruction::and(path),
        Instruction::jump_if_equal(path, 1, 0),
        Instruction::give(Action::Allow),
        Instruction::give(Action::KillProcess),
    ])
}

/// Technique: fault injection (a kernel without `fchmodat2`, made by a
/// filter that answers it `ENOSYS`); oracle: specification -- roadmap
/// M24.31's "no fallback" and fchmodat(2): the call is refused as the
/// kernel refused it, and no step of the C library's emulation through
/// `/proc` is taken, any of which would have ended the child by `SIGSYS`.
///
/// Verifies: REQ-SYSCALL-109
fn a_kernel_without_fchmodat2_is_said_and_no_other_way_is_tried() -> Result<(), Failed> {
    ran("fchmodat2_unsupported", Start::bare())?.passed()
}

fn refused_call() -> Result<(), String> {
    set_no_new_privs(true).map_err(|error| format!("no_new_privs: {}", said(&error)))?;
    seccomp_set_mode_filter(&answering("getppid", Action::KillProcess)?)
        .map_err(|error| format!("the filter: {}", said(&error)))?;
    let parent = std::os::unix::process::parent_id();
    Err(format!("getppid answered {parent}"))
}

#[expect(
    clippy::disallowed_methods,
    reason = "fchmodat2, which this child asks of a kernel made to lack it (ci/owners.tsv)"
)]
fn fchmodat2_unsupported() -> Result<(), String> {
    set_no_new_privs(true).map_err(|error| format!("no_new_privs: {}", said(&error)))?;
    seccomp_set_mode_filter(&without_fchmodat2()?)
        .map_err(|error| format!("the filter: {}", said(&error)))?;
    // A file's own name, not followed: what glibc's `fchmodat` emulates
    // through `/proc` where the kernel lacks the call, opening it `O_PATH`
    // and changing the bits of `/proc/self/fd/<n>`.
    let answered = fchmodat2(
        CWD,
        "/dev/null",
        Mode::from_raw_mode(0o755),
        AtFlags::SYMLINK_NOFOLLOW,
    );
    crate::check(answered == Err(Errno::NOSYS), || {
        format!("fchmodat2 answered {answered:?}")
    })
}

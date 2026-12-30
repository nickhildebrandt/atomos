// SPDX-License-Identifier: MIT OR Apache-2.0

//! `atomos_syscall::seccomp` in a process of its own: a filter that ends
//! the process for a call, installed in a child, which the call then ends.

use atomos_error::said;
use atomos_syscall::process::ChildStatus;
use atomos_syscall::seccomp::{Action, Instruction, SystemCall, seccomp_set_mode_filter};
use atomos_syscall::thread::set_no_new_privs;
use atomos_syscall_process::process::Signal;
use atomos_test_harness::Failed;

use crate::{Part, Start, Test, ran};

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[Test {
    name: "a_refused_call_ends_the_process_and_an_allowed_one_runs",
    body: a_refused_call_ends_the_process_and_an_allowed_one_runs,
}];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[Part {
    name: "refused_call",
    run: refused_call,
}];

/// A filter that answers `matched` for `call` and lets every other run.
fn answering(call: &str, matched: Action) -> Result<[Instruction; 4], String> {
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

fn refused_call() -> Result<(), String> {
    set_no_new_privs(true).map_err(|error| format!("no_new_privs: {}", said(&error)))?;
    seccomp_set_mode_filter(&answering("getppid", Action::KillProcess)?)
        .map_err(|error| format!("the filter: {}", said(&error)))?;
    let parent = std::os::unix::process::parent_id();
    Err(format!("getppid answered {parent}"))
}

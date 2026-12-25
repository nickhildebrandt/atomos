// SPDX-License-Identifier: Apache-2.0

//! The processes a process started, and theirs, as the kernel lists each
//! task's children (`/proc/<pid>/task/<tid>/children`, `proc_pid_task(5)`):
//! how a test finds a process of its own -- a server it started, a program
//! held in a sandbox it made -- without reading the machine's.
//!
//! **Why by descent, never by a listing of `/proc`.** A build machine runs
//! several gates at once, each the same tests: a process found among every
//! process of the machine by what it carries -- a word on its command line,
//! a path -- is another run's as often as it is this one's. The sandbox's
//! test took another gate's held program for its own, let it go, and left
//! its own held: two cases failed on every run beside such a gate
//! (2026-12-21). The processes a test started are its own by construction;
//! nothing another run starts is among them (CONTRIBUTING.md §5d rule 43).
//!
//! **What a listing is.** Each task lists the children it started itself,
//! so a process's children are the union of its threads' lists. A list is
//! the kernel's word at the moment it is read: a child that ends, or a
//! process that starts one meanwhile, may be read either way, and a caller
//! waiting for a process asks again rather than trusting one look. A
//! process that leaves its parent behind -- a daemon's double fork -- is
//! given to init or to a subreaper, and is no descendant from then on.
//! A kernel built without `CONFIG_PROC_CHILDREN` lists no children at all,
//! and every process has none: [`listed`] says whether this one lists
//! them.
//!
//! **Whether a process has ended** is waited for as the kernel says it
//! ([`ended_within`]): its pidfd turns readable as it ends (`pidfd_open(2)`),
//! and the wait blocks in `poll(2)` until then or until its bound -- never a
//! look, a pause and another look (CONTRIBUTING.md §5d rule 44).

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{PidfdFlags, pidfd_open};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

use crate::timeout::Timeout;

/// The processes `process` started, and theirs, as the machine's kernel
/// lists them now; never `process` itself.
#[must_use]
pub fn descendants(process: u32) -> Vec<u32> {
    listed_under(Path::new("/proc"), process)
}

/// Whether the machine's kernel lists each task's children: built with
/// `CONFIG_PROC_CHILDREN`, which Debian's kernels are. A test that waits
/// for a descendant asks first, and fails where nothing could be found
/// rather than waiting for nothing.
#[must_use]
pub fn listed() -> bool {
    Path::new("/proc/thread-self/children").is_file()
}

/// [`descendants`], as the `proc` filesystem at `proc` lists them. A task
/// whose list cannot be read has none; a number listed twice is taken once.
fn listed_under(proc: &Path, process: u32) -> Vec<u32> {
    let mut found = Vec::new();
    let mut next = vec![process];
    while let Some(parent) = next.pop() {
        let Ok(tasks) = std::fs::read_dir(proc.join(parent.to_string()).join("task")) else {
            continue;
        };
        for task in tasks.flatten() {
            let Ok(children) = std::fs::read_to_string(task.path().join("children")) else {
                continue;
            };
            for child in children
                .split_whitespace()
                .filter_map(|pid| pid.parse().ok())
            {
                if child != process && !found.contains(&child) {
                    found.push(child);
                    next.push(child);
                }
            }
        }
    }
    found
}

/// Whether `process` has ended within `within`: ended and not yet reaped
/// -- a zombie -- or gone. The wait blocks until the kernel says so, its
/// pidfd readable, or until `within` has passed. A process already reaped,
/// or an ID no process has, has ended; an ID reused since by another process
/// is that process's, as every ID is, so a caller waits for a process it
/// knows is not reaped yet, or one whose parent it is.
///
/// # Errors
///
/// What the kernel answered to `pidfd_open(2)` -- but [`Errno::SRCH`], a
/// process gone -- or to `poll(2)`; a signal handled meanwhile
/// ([`Errno::INTR`]) is no answer, and the wait goes on for the time left
/// (the kit's own `polled` module).
pub fn ended_within(process: u32, within: Timeout) -> Result<bool, Errno> {
    ended_by(process, within.duration())
}

/// [`ended_within`] with a bound of any length: its tests show a bound of
/// none, which no category is.
fn ended_by(process: u32, bound: Duration) -> Result<bool, Errno> {
    let Some(pid) = i32::try_from(process).ok().and_then(Pid::from_raw) else {
        return Ok(true);
    };
    let named = match pidfd_open(pid, PidfdFlags::empty()) {
        Err(Errno::SRCH) => return Ok(true),
        opened => opened?,
    };
    let deadline = Instant::now() + bound;
    let ready = crate::polled::within(deadline, |left| {
        poll(&mut [PollFd::new(&named, PollFlags::IN)], Some(left))
    })?;
    Ok(ready > 0)
}

#[cfg(test)]
mod tests {
    use std::process::Stdio;
    use std::time::Duration;

    use super::{descendants, ended_by, ended_within, listed, listed_under};
    use crate::timeout::Timeout;

    /// State transition of a child, oracle `pidfd_open(2)`'s contract: running
    /// (the bound passes, not ended), ended but not reaped (ended at once,
    /// woken by the end, not the bound), reaped (ended, its ID no process's).
    /// Verifies: STD-TEST-12
    #[test]
    fn a_process_is_waited_for_until_it_ends_and_its_end_wakes_the_wait() {
        let mut child = crate::run::command("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("cat runs");
        assert_eq!(
            ended_by(child.id(), Duration::ZERO),
            Ok(false),
            "cat waits on its input"
        );
        drop(child.stdin.take());
        assert_eq!(ended_within(child.id(), Timeout::Answer), Ok(true));
        assert!(
            crate::run::reaped(&mut child, crate::timeout::Timeout::Answer)
                .expect("cat ended")
                .success()
        );
        assert_eq!(ended_by(child.id(), Duration::ZERO), Ok(true), "reaped");
    }

    /// Boundary values of the ID, oracle `pidfd_open(2)`'s range: nought and
    /// one past `i32` are no process's.
    /// Verifies: STD-TEST-12
    #[test]
    fn an_id_no_process_has_has_ended() {
        assert_eq!(ended_within(0, Timeout::Answer), Ok(true));
        assert_eq!(ended_within(u32::MAX, Timeout::Answer), Ok(true));
    }

    #[test]
    fn descendants_are_each_task_s_children_taken_once_and_unreadable_ones_none() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let proc = temporary.path();
        let children = |pid: u32, task: u32, listed: &str| {
            let task = proc.join(format!("{pid}/task/{task}"));
            std::fs::create_dir_all(&task).expect("a task");
            std::fs::write(task.join("children"), listed).expect("its children");
        };
        // Two threads of 1, a grandchild 3, a child listed twice, and a
        // number that would make a cycle back to 1.
        children(1, 1, "2 ");
        children(1, 5, "4 2");
        children(2, 2, "3 1 x");
        // A task whose list is no file.
        std::fs::create_dir_all(proc.join("4/task/4/children")).expect("a directory");
        let mut found = listed_under(proc, 1);
        found.sort_unstable();
        assert_eq!(found, [2, 3, 4]);
        assert_eq!(listed_under(proc, 9), Vec::<u32>::new());
    }

    #[test]
    fn a_process_this_one_started_is_listed_as_its_descendant() {
        assert!(listed(), "this kernel lists each task's children");
        // A child that waits on its input: running until the test closes it,
        // so that it is listed whenever it is asked for.
        let mut child = crate::run::command("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("cat runs");
        let own = descendants(std::process::id());
        assert!(own.contains(&child.id()), "{own:?} lacks {}", child.id());
        assert!(!own.contains(&std::process::id()), "this process itself");
        // The machine's first process is none of this test's.
        assert!(!own.contains(&1), "{own:?}");
        assert_eq!(
            descendants(child.id()),
            Vec::<u32>::new(),
            "cat starts none"
        );
        drop(child.stdin.take());
        assert!(
            crate::run::reaped(&mut child, crate::timeout::Timeout::Answer)
                .expect("cat ended")
                .success()
        );
    }
}

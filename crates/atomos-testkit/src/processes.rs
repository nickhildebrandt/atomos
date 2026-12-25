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
//! **What a listing is, by the kernel's source** (`fs/proc/base.c`,
//! `fs/proc/array.c`). Each task lists the children it started itself, so
//! a process's children are the union of its threads' lists -- and a child
//! of a thread that ends is moved to the end of another thread's list. A
//! listing is no snapshot: a process that lives throughout the read can
//! still be left out of it, in two ways.
//!
//! - *A thread that ends while its process's threads are read.* The
//!   directory `task` is read a thread after the next (`next_tid`), and the
//!   walk stops where the thread it stands on has ended meanwhile
//!   (`pid_alive`): the threads after it, and the children they started,
//!   are not read at all. A test process's threads come and go as its
//!   tests start and end -- 2026-12-24 on build18, the list of the test
//!   process lacked the `cat` the reading test had started.
//! - *A child reaped while its thread's list is read.* The list is read an
//!   entry after the next, each under its own hold of the kernel's lock
//!   (`get_children_pid`): the next after one still listed is its sibling,
//!   but after one reaped meanwhile -- an ended child not yet reaped stays
//!   listed -- the walk counts its place again from the first, and skips
//!   one for every child reaped before it. A call walks the list until it
//!   ends, the call's buffer is full or the kernel's of a page is (some 500
//!   children), and the next call walks again from the first: the list is
//!   read in one walk by calls of a page or more (`children_of_task`), a
//!   reading made of short calls walks again at each.
//!
//! So one list is exact where neither can happen: [`started_by_thread`],
//! the processes one thread started -- its own list, never the directory
//! of threads -- while no child of it is reaped meanwhile, which a test
//! makes sure of where its children are waited for by the thread that
//! started them, and that thread is the one reading or is waiting on
//! something else. [`descendants`], through every thread of a process, is
//! the kernel's word over the time it is read, which a caller asks again
//! rather than trusting one look, or reads of a process whose threads all
//! live and which reaps nothing meanwhile: a process held, waiting on what
//! the test alone gives it. A process that leaves its parent behind -- a
//! daemon's double fork -- is given to init or to a subreaper, and is no
//! descendant from then on. A kernel built without `CONFIG_PROC_CHILDREN`
//! lists no children at all, and every process has none: [`listed`] says
//! whether this one lists them.
//!
//! **Whether a process has ended** is waited for as the kernel says it
//! ([`ended_within`]): its pidfd turns readable as it ends (`pidfd_open(2)`),
//! and the wait blocks in `poll(2)` until then or until its bound -- never a
//! look, a pause and another look (CONTRIBUTING.md §5d rule 44).

use std::io::Read as _;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{PidfdFlags, pidfd_open};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

/// The processes `process` started, and theirs, as the machine's kernel
/// lists them over the time they are read; never `process` itself. Exact
/// only where no thread of a process listed ends, and no child is reaped,
/// meanwhile (the module's words); else a caller asks again.
#[must_use]
pub fn descendants(process: u32) -> Vec<u32> {
    listed_under(Path::new("/proc"), process)
}

/// The processes the thread `thread` of this process started, and theirs:
/// its own list of children, never the directory of this process's threads,
/// which a thread that ends meanwhile cuts short. Each child of `thread`
/// that lives throughout the read and is reaped by no thread meanwhile is
/// listed -- the list is read in one walk, which a child reaped meanwhile
/// alone could make skip one -- and what each of them started, as
/// [`descendants`] says it.
#[must_use]
pub fn started_by_thread(thread: Pid) -> Vec<u32> {
    started_under(Path::new("/proc"), thread)
}

/// [`started_by_thread`], as the `proc` filesystem at `proc` lists them.
fn started_under(proc: &Path, thread: Pid) -> Vec<u32> {
    let own = std::process::id();
    let task = proc
        .join(own.to_string())
        .join("task")
        .join(thread.as_raw_nonzero().to_string());
    let mut found: Vec<u32> = Vec::new();
    for child in children_of_task(&task).unwrap_or_default() {
        if child != own && !found.contains(&child) {
            found.push(child);
            for grandchild in listed_under(proc, child) {
                if !found.contains(&grandchild) {
                    found.push(grandchild);
                }
            }
        }
    }
    found
}

/// The children the task at `task` lists (`<task>/children`), read in one
/// walk where they fit the kernel's page: each call walks the list from
/// its first entry until it ends or the kernel's page or the call's buffer
/// is full, so the file is read by calls of more than a page, never by
/// short ones. None where it cannot be read.
fn children_of_task(task: &Path) -> Option<Vec<u32>> {
    /// As much as a call asks for: more than the kernel's page.
    const CALL: usize = 1 << 16;
    let mut file = std::fs::File::open(task.join("children")).ok()?;
    let mut text = Vec::new();
    let mut buffer = vec![0_u8; CALL];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => text.extend_from_slice(&buffer[..read]),
            Err(_) => return None,
        }
    }
    Some(
        String::from_utf8_lossy(&text)
            .split_whitespace()
            .filter_map(|pid| pid.parse().ok())
            .collect(),
    )
}

/// Whether the machine's kernel lists each task's children: built with
/// `CONFIG_PROC_CHILDREN`, which Debian's kernels are. A test that waits
/// for a descendant asks first, and fails where nothing could be found
/// rather than waiting for nothing.
#[must_use]
pub fn listed() -> bool {
    Path::new("/proc/thread-self/children").is_file()
}

/// The processes `process` started, and theirs, each stopped (`SIGSTOP`)
/// before its lists are read, `process` first: exact, as a stopped process
/// reaps nothing and none of its threads ends while its lists are read (the
/// module's words), so that what is found can all be ended. A process the
/// signal no longer reaches -- one ending -- is read as it is.
pub(crate) fn stopped_descendants(process: u32) -> Vec<u32> {
    held_under(Path::new("/proc"), process, &mut |pid| {
        let _ = i32::try_from(pid).ok().and_then(Pid::from_raw).map(|pid| {
            atomos_syscall_process::process::kill_process(
                pid,
                atomos_syscall_process::process::Signal::STOP,
            )
        });
    })
}

/// [`descendants`], as the `proc` filesystem at `proc` lists them. A task
/// whose list cannot be read has none; a number listed twice is taken once.
fn listed_under(proc: &Path, process: u32) -> Vec<u32> {
    held_under(proc, process, &mut |_| {})
}

/// [`listed_under`], each process handed to `hold` before its lists are
/// read, `process` first.
fn held_under(proc: &Path, process: u32, hold: &mut dyn FnMut(u32)) -> Vec<u32> {
    let mut found = Vec::new();
    let mut next = vec![process];
    while let Some(parent) = next.pop() {
        hold(parent);
        let Ok(tasks) = std::fs::read_dir(proc.join(parent.to_string()).join("task")) else {
            continue;
        };
        for task in tasks.flatten() {
            let Some(children) = children_of_task(&task.path()) else {
                continue;
            };
            for child in children {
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
/// process gone, and [`Errno::INVAL`], an ID that names no process now: one
/// its reaper is releasing, its ID found an instant before it is let go
/// (`pidfd_prepare`, no task of the ID's thread group left), as a reaper
/// that waits for its orphans as they end -- the runner's stage -- does at
/// any moment -- or to `poll(2)`; a signal handled meanwhile
/// ([`Errno::INTR`]) is no answer, and the wait goes on for the time left
/// (the kit's own `polled` module).
pub fn ended_within(process: u32, within: Duration) -> Result<bool, Errno> {
    let Some(pid) = i32::try_from(process).ok().and_then(Pid::from_raw) else {
        return Ok(true);
    };
    let named = match pidfd_open(pid, PidfdFlags::empty()) {
        Err(Errno::SRCH | Errno::INVAL) => return Ok(true),
        opened => opened?,
    };
    let deadline = Instant::now() + within;
    let ready = crate::polled::within(deadline, |left| {
        poll(&mut [PollFd::new(&named, PollFlags::IN)], Some(left))
    })?;
    Ok(ready > 0)
}

#[cfg(test)]
mod tests {
    use std::process::Stdio;
    use std::time::Duration;

    use super::{
        Pid, descendants, ended_within, held_under, listed, listed_under, started_by_thread,
        started_under,
    };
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
            ended_within(child.id(), Duration::ZERO),
            Ok(false),
            "cat waits on its input"
        );
        drop(child.stdin.take());
        assert_eq!(
            ended_within(child.id(), Timeout::Answer.duration()),
            Ok(true)
        );
        assert!(child.wait().expect("cat ended").success());
        assert_eq!(ended_within(child.id(), Duration::ZERO), Ok(true), "reaped");
    }

    /// Boundary values of the ID, oracle `pidfd_open(2)`'s range: nought and
    /// one past `i32` are no process's.
    /// Verifies: STD-TEST-12
    #[test]
    fn an_id_no_process_has_has_ended() {
        assert_eq!(ended_within(0, Duration::ZERO), Ok(true));
        assert_eq!(ended_within(u32::MAX, Duration::ZERO), Ok(true));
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

    /// Partition of the fake `proc`'s lists, oracle the module's words: a
    /// thread's own children, this process itself among them left out, a
    /// child listed twice taken once, its children through every thread of
    /// it, a thread with no list none.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_thread_s_own_children_are_listed_with_theirs_and_this_process_never() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let proc = temporary.path();
        let own = std::process::id();
        let children = |pid: u32, task: u32, listed: &str| {
            let task = proc.join(format!("{pid}/task/{task}"));
            std::fs::create_dir_all(&task).expect("a task");
            std::fs::write(task.join("children"), listed).expect("its children");
        };
        // The thread 7 of this process started 21, 20 and, as the list says
        // it, this process, and lists 21 twice; 20's thread 22 started 21
        // too, and 23.
        children(own, 7, &format!("21 {own} 20 21"));
        children(20, 20, "");
        children(20, 22, "21 23");
        let thread = |raw: i32| Pid::from_raw(raw).expect("an ID");
        let mut found = started_under(proc, thread(7));
        found.sort_unstable();
        assert_eq!(found, [20, 21, 23]);
        assert_eq!(started_under(proc, thread(8)), Vec::<u32>::new());
    }

    /// Scenario, oracle the kernel's list of the reading thread: 400 times,
    /// sixteen threads started before the reading one end at moments spread
    /// over 0.4 ms while it reads -- a thread ending under the walk of a
    /// process's threads stops it, and so `descendants` of this process
    /// lost 102 of 60,000 looks on atomos-build12 (2026-12-24), the `cat`
    /// of build18's failure among them -- and the child the reading thread
    /// started is listed at every look, and nothing else.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_process_this_thread_started_is_listed_however_threads_before_it_end() {
        assert!(listed(), "this kernel lists each task's children");
        for round in 0_u64..400 {
            let ending: Vec<_> = (0_u64..16)
                .map(|index| {
                    std::thread::spawn(move || {
                        let until = std::time::Instant::now()
                            + Duration::from_micros((round * 7 + index * 13) % 400);
                        while std::time::Instant::now() < until {
                            std::hint::spin_loop();
                        }
                    })
                })
                .collect();
            let (child, looks) = std::thread::spawn(|| {
                let this = atomos_syscall::thread::gettid().expect("this thread's ID");
                // A child that waits on its input: running until the test
                // closes it, and reaped by this thread alone.
                let mut child = crate::run::command("cat")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()
                    .expect("cat runs");
                let looks: Vec<Vec<u32>> = (0..5).map(|_| started_by_thread(this)).collect();
                drop(child.stdin.take());
                assert!(child.wait().expect("cat ended").success());
                (child.id(), looks)
            })
            .join()
            .expect("the reading thread ended");
            for thread in ending {
                thread.join().expect("a thread ended");
            }
            for look in looks {
                assert_eq!(
                    look,
                    [child],
                    "round {round}: this thread started cat alone"
                );
            }
        }
    }

    /// Scenario, oracle the shell's own word: a process that started one
    /// and waits for it -- its one thread lives, and it reaps nothing while
    /// it is read -- lists it, and the process it started lists none.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_held_process_lists_what_it_started() {
        use std::io::BufRead as _;

        assert!(listed(), "this kernel lists each task's children");
        let mut shell = crate::run::command("sh")
            .args(["-c", "sleep 600 & echo started; wait"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("sh runs");
        let mut said = String::new();
        std::io::BufReader::new(shell.stdout.take().expect("its output"))
            .read_line(&mut said)
            .expect("its word");
        // Said once the shell forked the process that runs `sleep` -- which
        // may not have become it yet: listed, the shell waiting for it.
        assert_eq!(said, "started\n");
        let started = descendants(shell.id());
        let [sleeping] = started[..] else {
            panic!("one process started, not {started:?}");
        };
        // The shell's child, as its `stat` says (`proc_pid_stat(5)`, field 4).
        let stat = std::fs::read_to_string(format!("/proc/{sleeping}/stat")).expect("its stat");
        let parent = stat
            .rsplit_once(')')
            .and_then(|(_, after)| after.split_whitespace().nth(1))
            .and_then(|parent| parent.parse::<u32>().ok());
        assert_eq!(parent, Some(shell.id()), "{stat}");
        assert_eq!(
            descendants(sleeping),
            Vec::<u32>::new(),
            "sleep starts none"
        );
        let pid = i32::try_from(sleeping)
            .ok()
            .and_then(Pid::from_raw)
            .expect("an ID");
        atomos_syscall_process::process::kill_process(
            pid,
            atomos_syscall_process::process::Signal::KILL,
        )
        .expect("sleep ended");
        assert!(shell.wait().expect("sh ended").success());
    }

    /// State transition, oracle the module's words: each process is held
    /// before its lists are read, the first one first -- a fake `proc` whose
    /// lists are whole only once their process is held, as a stopped
    /// process's are: what a held one started is found, and theirs.
    /// Verifies: STD-TEST-12
    #[test]
    fn each_process_is_held_before_its_lists_are_read() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let proc = temporary.path();
        // 30 started 31 through its thread 32, and 31 started 33; a list is
        // written only as its process is held.
        let lists = [(30, 32, "31"), (31, 31, "33"), (33, 33, "")];
        for (pid, task, _) in lists {
            std::fs::create_dir_all(proc.join(format!("{pid}/task/{task}"))).expect("a task");
        }
        let mut held = Vec::new();
        let found = held_under(proc, 30, &mut |pid| {
            held.push(pid);
            for (process, task, listed) in lists {
                if process == pid {
                    std::fs::write(proc.join(format!("{pid}/task/{task}/children")), listed)
                        .expect("its children");
                }
            }
        });
        assert_eq!(found, [31, 33]);
        assert_eq!(held, [30, 31, 33]);
    }
}

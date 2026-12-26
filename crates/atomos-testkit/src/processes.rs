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
//! **What a listing is, and what it holds.** Each task lists the children
//! it started itself, so a process's children are the union of its
//! threads' lists. The kernel reads both lists -- a process's threads
//! (`/proc/<pid>/task`) and a thread's children -- by position, and a list
//! taken in parts goes on from a place counted from its start: where an
//! entry already read has gone meanwhile, the count goes one too far, and
//! the entry after the place is left out (`first_tid`, `next_tid` and
//! `proc_task_readdir` in the kernel's `fs/proc/base.c`, `get_children_pid`
//! in `fs/proc/array.c`). A test's process ends a thread with each test, and
//! a child a test had just started was left out with its thread 3 rounds in
//! 300 (2026-12-25). So each list is read again until two readings in a row
//! agree, at most [`READINGS`] times -- a list that changed on each is taken
//! as every number any of its readings gave, which leaves out nothing an
//! agreeing pair would have held, so that a process that starts children
//! without pause is still stopped whole --, and the threads' lists are read
//! before the first thread's (the leader's), to which the kernel hands the
//! children of a thread that ends (`find_new_reaper`, `kernel/exit.c`).
//! What that holds, of each process the descent reaches, while its first
//! thread runs:
//!
//! - **A child of a thread read is listed** if it lives through the listing
//!   and stays that thread's child, or goes to the first thread as its
//!   thread ends. An entry the kernel read and that went before the
//!   listing ended is in that reading and in no later one: a child leaves
//!   a thread's list only as it is reaped or as the thread ends, and a
//!   number is given again only once the kernel's cyclic count of IDs has
//!   come round (`alloc_pid`, `kernel/pid.c`). Two readings that agree
//!   therefore left nothing out.
//! - **A thread is read** if it is the caller's own -- named by its number
//!   (`/proc/thread-self`), never by the listing -- or the first thread, or
//!   one the listing of threads gives. Two readings that agree leave no
//!   thread out for an entry read and gone, as above, but one case they
//!   cannot see: a thread that ended in the moment the listing came to it
//!   is counted as read and listed not ("The task has just exited",
//!   `proc_task_readdir`), and the listing goes on one thread too far,
//!   leaving out the thread after it, alike in every reading the ends of
//!   other threads time so. The children of a thread left out so are not
//!   listed, unless they went to the first thread. So of a test's own
//!   process, every child of the calling thread is listed; a child another
//!   of its threads started, and a grandchild under a program whose
//!   threads end meanwhile, may be missed.
//!
//! A child that ends, or a process that starts one meanwhile, may be read
//! either way, and a caller waiting for a process asks again rather than
//! trusting one look. A process that leaves its parent behind -- a
//! daemon's double fork -- is given to init or to a subreaper, and is no
//! descendant from then on. A kernel built without `CONFIG_PROC_CHILDREN`
//! lists no children at all, and every process has none: [`listed`] says
//! whether this one lists them.
//!
//! **Whether a process has ended** is waited for as the kernel says it
//! ([`ended_within`]): its pidfd turns readable as it ends (`pidfd_open(2)`),
//! and the wait blocks in `poll(2)` until then or until its bound -- never a
//! look, a pause and another look (CONTRIBUTING.md §5d rule 44).

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{PidfdFlags, pidfd_open};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

/// The processes `process` started, and theirs, as the machine's kernel
/// lists them now; never `process` itself. What a listing holds is the
/// module's to say: of this process, every child of the calling thread
/// that lives through the listing is in it.
#[must_use]
pub fn descendants(process: u32) -> Vec<u32> {
    let caller = if process == std::process::id() {
        own_thread()
    } else {
        None
    };
    listed_by(&mut Proc(Path::new("/proc")), process, caller)
}

/// Whether the machine's kernel lists each task's children: built with
/// `CONFIG_PROC_CHILDREN`, which Debian's kernels are. A test that waits
/// for a descendant asks first, and fails where nothing could be found
/// rather than waiting for nothing.
#[must_use]
pub fn listed() -> bool {
    Path::new("/proc/thread-self/children").is_file()
}

/// How many times a list is read, at the most, for two readings in a row
/// that agree: a list differs from one reading to the next only where a
/// thread or a child started or ended in between, which no test's process
/// does between each of 64 readings in a row.
pub const READINGS: usize = 64;

/// The kernel's lists a listing reads: a process's threads, and a thread's
/// children, each as its numbers; none where it cannot be read -- the
/// process or the thread has ended.
trait Lists {
    /// The threads of `process`.
    fn threads(&mut self, process: u32) -> Option<Vec<u32>>;
    /// The children of thread `thread` of `process`.
    fn children(&mut self, process: u32, thread: u32) -> Option<Vec<u32>>;
}

/// The lists of the `proc` filesystem at its path.
struct Proc<'a>(&'a Path);

impl Lists for Proc<'_> {
    fn threads(&mut self, process: u32) -> Option<Vec<u32>> {
        let listing = std::fs::read_dir(self.0.join(process.to_string()).join("task")).ok()?;
        let mut threads = Vec::new();
        for entry in listing {
            threads.extend(
                entry
                    .ok()?
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<u32>().ok()),
            );
        }
        Some(threads)
    }

    fn children(&mut self, process: u32, thread: u32) -> Option<Vec<u32>> {
        let path = self.0.join(format!("{process}/task/{thread}/children"));
        let listed = std::fs::read_to_string(path).ok()?;
        Some(
            listed
                .split_whitespace()
                .filter_map(|pid| pid.parse().ok())
                .collect(),
        )
    }
}

/// The calling thread's number, as `/proc/thread-self` names it; none where
/// it cannot be read.
fn own_thread() -> Option<u32> {
    let link = std::fs::read_link("/proc/thread-self").ok()?;
    link.file_name()
        .and_then(std::ffi::OsStr::to_str)
        .and_then(|name| name.parse().ok())
}

/// [`descendants`], as `lists` gives them: of `process` the threads it
/// lists and `caller`, the calling thread of `process`, where it is one.
/// A number listed twice is taken once.
fn listed_by(lists: &mut impl Lists, process: u32, caller: Option<u32>) -> Vec<u32> {
    let mut found = Vec::new();
    let mut next = vec![process];
    while let Some(parent) = next.pop() {
        let caller = caller.filter(|_| parent == process);
        for child in children_of(lists, parent, caller) {
            if child != process && !found.contains(&child) {
                found.push(child);
                next.push(child);
            }
        }
    }
    found
}

/// The children of each thread of `process` -- those its listing of threads
/// gives and `caller` -- and then of its first thread, whose number is the
/// process's, each list as two readings in a row give it.
fn children_of(lists: &mut impl Lists, process: u32, caller: Option<u32>) -> Vec<u32> {
    let mut threads: BTreeSet<u32> = settled(|| lists.threads(process))
        .into_iter()
        .chain(caller)
        .collect();
    threads.remove(&process);
    let mut children = Vec::new();
    for thread in threads.into_iter().chain(std::iter::once(process)) {
        children.extend(settled(|| lists.children(process, thread)));
    }
    children
}

/// What `read` gives twice in a row, read up to [`READINGS`] times; nothing
/// where both of those readings found no list. Where no two readings in a
/// row agree, every number any of them gave, each once.
fn settled(mut read: impl FnMut() -> Option<Vec<u32>>) -> Vec<u32> {
    let mut last = read();
    let mut seen = BTreeSet::new();
    for _ in 1..READINGS {
        let again = read();
        if again == last {
            return again.unwrap_or_default();
        }
        seen.extend(last.into_iter().flatten());
        last = again;
    }
    seen.extend(last.into_iter().flatten());
    seen.into_iter().collect()
}

/// Whether `process` has ended within `within`: ended and not yet reaped
/// -- a zombie -- or gone. The wait blocks until the kernel says so, its
/// pidfd readable, or until `within` has passed. A process already reaped,
/// one being reaped, or an ID no process has, has ended; an ID reused since
/// by another process is that process's, as every ID is, so a caller waits
/// for a process it knows is not reaped yet, or one whose parent it is.
///
/// `pidfd_open(2)` says a process gone in two ways. [`Errno::SRCH`]: no
/// task has the ID. [`Errno::INVAL`], to an ID above nought asked without
/// flags: a task has the ID, but no thread group's leader -- a thread of
/// another process; or the ID of a process its reaping has taken out of its
/// thread group, which the kernel frees a moment later, or only once the
/// process group it led has no member left. A process reaped on another
/// thread while a test asked was answered so (2026-12-25).
///
/// # Errors
///
/// What the kernel answered to `pidfd_open(2)` -- but the two that say a
/// process gone -- or to `poll(2)`; a signal handled meanwhile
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
    use std::collections::BTreeMap;
    use std::process::Stdio;
    use std::time::Duration;

    use super::{Lists, READINGS, descendants, ended_within, listed, listed_by};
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

    /// The kernel's lists as a test scripts them: each list's readings in
    /// turn, its last reading again once they are used up; none for a list
    /// not scripted.
    #[derive(Default)]
    struct Scripted {
        threads: BTreeMap<u32, Vec<Option<Vec<u32>>>>,
        children: BTreeMap<(u32, u32), Vec<Option<Vec<u32>>>>,
    }

    /// The next of `readings`.
    fn next(readings: &mut Vec<Option<Vec<u32>>>) -> Option<Vec<u32>> {
        if readings.len() > 1 {
            readings.remove(0)
        } else {
            readings.first().cloned().flatten()
        }
    }

    impl Lists for Scripted {
        fn threads(&mut self, process: u32) -> Option<Vec<u32>> {
            self.threads.get_mut(&process).and_then(next)
        }

        fn children(&mut self, process: u32, thread: u32) -> Option<Vec<u32>> {
            self.children.get_mut(&(process, thread)).and_then(next)
        }
    }

    /// State transition past the reaping, oracle `pidfd_open(2)`'s
    /// contract: a process reaped while the group it led has a member keeps
    /// its ID in use by no thread group's leader -- the state every process
    /// is in for a moment while it is reaped -- and has ended.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_process_reaped_while_its_group_lives_on_has_ended() {
        use std::os::unix::process::CommandExt as _;

        use atomos_syscall_process::process::{Pid, Signal, kill_process_group};

        // The shell leads a group of its own, leaves a member in it, and
        // ends; a shell without job control keeps its jobs in its group.
        let mut leader = crate::run::command("/bin/sh")
            .args(["-c", "sleep 3600 & exit 0"])
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh runs");
        let reaped = leader.wait();
        let ended = ended_within(leader.id(), Duration::ZERO);
        // Its member is killed before anything is judged, so that a test
        // that fails leaves no process behind.
        let group = i32::try_from(leader.id())
            .ok()
            .and_then(Pid::from_raw)
            .expect("a process group's ID");
        let killed = kill_process_group(group, Signal::KILL);
        assert!(
            reaped.as_ref().is_ok_and(std::process::ExitStatus::success),
            "{reaped:?}"
        );
        killed.expect("its member killed");
        assert_eq!(ended, Ok(true));
    }

    #[test]
    fn a_thread_left_out_is_read_where_it_is_the_caller_and_a_list_is_read_until_it_agrees() {
        let mut lists = Scripted::default();
        // Process 1's threads, every reading alike, without its thread 5, as
        // the kernel's listing left a thread out while another ended: 5 is
        // the caller, read by its own number, and started 4.
        lists.threads.insert(1, vec![Some(vec![1, 3])]);
        lists.children.insert((1, 5), vec![Some(vec![4])]);
        // Thread 3 started 2 and 6; its first reading left 6 out, as an
        // entry read before it went meanwhile.
        lists.children.insert(
            (1, 3),
            vec![Some(vec![2]), Some(vec![2, 6]), Some(vec![2, 6])],
        );
        // The first thread, read last: 7, handed to it as a thread that
        // started it ended between the readings, and 2 listed again.
        lists.children.insert(
            (1, 1),
            vec![Some(vec![]), Some(vec![7, 2]), Some(vec![7, 2])],
        );
        // 2's child 8; 4's child would make a cycle back to 1; 6, 7 and 8
        // list nothing that can be read.
        lists.threads.insert(2, vec![Some(vec![2])]);
        lists.children.insert((2, 2), vec![Some(vec![8])]);
        lists.threads.insert(4, vec![Some(vec![4])]);
        lists.children.insert((4, 4), vec![Some(vec![1])]);
        let mut found = listed_by(&mut lists, 1, Some(5));
        found.sort_unstable();
        assert_eq!(found, [2, 4, 6, 7, 8]);
        assert_eq!(listed_by(&mut lists, 9, None), Vec::<u32>::new());
    }

    /// A process whose threads change on every reading is listed with the
    /// children of every thread any reading gave: one that starts threads
    /// without pause is still stopped whole.
    #[test]
    fn a_list_that_changes_on_every_reading_is_taken_as_all_its_readings_gave() {
        let mut lists = Scripted::default();
        let readings = (0..=READINGS)
            .map(|reading| Some(vec![1, u32::try_from(reading).expect("a small number") + 2]))
            .collect();
        lists.threads.insert(1, readings);
        lists.children.insert((1, 2), vec![Some(vec![100])]);
        lists.children.insert((1, 65), vec![Some(vec![101])]);
        let mut found = listed_by(&mut lists, 1, None);
        found.sort_unstable();
        assert_eq!(found, [100, 101]);
    }

    /// A child the calling thread started, listed by that thread while eight
    /// threads made before it end, each of 50 times. Listed from each
    /// thread's children as one reading of the kernel's listing of threads
    /// gave them, a child so started by another thread was lacking in 268
    /// listings of 3,000 (2026-12-25).
    #[test]
    fn a_child_of_the_calling_thread_is_listed_while_threads_made_before_it_end() {
        use std::sync::{Arc, Barrier};

        for _ in 0..50 {
            let ending = Arc::new(Barrier::new(9));
            let ended: Vec<_> = (0..8)
                .map(|_| {
                    let ending = Arc::clone(&ending);
                    std::thread::spawn(move || {
                        ending.wait();
                    })
                })
                .collect();
            let caller = std::thread::spawn(move || {
                let mut child = crate::run::command("cat")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()
                    .expect("cat runs");
                ending.wait();
                let own = descendants(std::process::id());
                drop(child.stdin.take());
                assert!(child.wait().expect("cat ended").success());
                (child.id(), own)
            });
            let (child, own) = caller.join().expect("the calling thread");
            for thread in ended {
                thread.join().expect("a thread that ended");
            }
            assert!(own.contains(&child), "{own:?} lacks {child}");
        }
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
        assert!(child.wait().expect("cat ended").success());
    }
}

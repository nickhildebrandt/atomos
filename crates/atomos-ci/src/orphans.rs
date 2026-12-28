// SPDX-License-Identifier: Apache-2.0

//! The orphans handed to a reaper (`PR_SET_CHILD_SUBREAPER`): listed,
//! named and ended -- the one way the driver finds and says what a process
//! it started left running, for the run's reaper ([`crate::reaper`]) and
//! for the stage each program of the test steps is started through
//! ([`crate::programs::stage`]).
//!
//! A process whose parent ends is handed to the nearest ancestor that is a
//! reaper of orphans, rather than to the init of its namespace, whatever
//! it did to leave its parent's group or session (`setsid(2)`, a double
//! `fork(2)`): only a process another one starts for it -- a service
//! manager's unit, a bus's activation -- is no descendant, and no reaper's.
//! The kernel hands an orphan over before it says the end of its parent
//! (`exit_notify` reparents the children, then tells the parent), so that a
//! reaper that waited for a child's end lists every orphan that child
//! left.
//!
//! **The listing** is the kernel's list of each thread's children
//! (`/proc/<pid>/task/<tid>/children`, `proc_pid_task(5)`). It is whole
//! only where no listed child leaves the list while it is read: the kernel
//! fetches each entry under its own lock and, where the entry before it
//! has left, counts its way from the head again (`get_children_pid` in
//! `fs/proc/array.c`), so that a child reaped between two fetches hides its
//! neighbour. A child leaves the list when it is reaped -- an ended child
//! not yet reaped stays listed -- and only its parent reaps it. A reaper
//! that lists its children and reaps them in turn, never at once, reads a
//! whole list each time; a child handed over after the read is found by the
//! next, which the end of the child that left it brings about. That holds
//! for a reaper of one thread, which alone reaps its children: a thread of
//! a process that ends while its threads' lists are read stops the walk
//! over them (`proc_task_readdir`), and a list read while another thread
//! reaps may skip one.
//!
//! It is not the case of CONTRIBUTING.md §5d rule 43, which has a test
//! find its processes by their parents: the reaper reads only its own
//! children, which it alone reaps, one at a time, and looks for no test's.

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{
    Pid, Signal, WaitId, WaitIdOptions, kill_process, kill_process_group, waitid,
};

/// How much of a left process's command line is said.
pub const LINE: usize = 160;

/// The kernel's flag of a task that has begun to end (`PF_EXITING`,
/// `include/linux/sched.h`), in the flags field of `/proc/<pid>/stat`.
const EXITING: u64 = 0x4;

/// The bit of `SIGKILL` in the kernel's masks of pending signals
/// (`SigPnd` and `ShdPnd` of `/proc/<pid>/status`): signal 9, its bit 8.
const KILL_PENDING: u64 = 1 << 8;

/// The process `pid`'s name, ID and command line, as the kernel says them
/// (`/proc/<pid>/comm` and `cmdline`), so that what left it is found:
/// `sleep (4242: sleep 600)`, its command line cut at [`LINE`] characters,
/// which the display shows escaped as it shows every text; `? (4242)` where
/// it ended before it was read.
#[must_use]
pub fn name_of(pid: Pid) -> String {
    let id = pid.as_raw_nonzero();
    let name = std::fs::read_to_string(format!("/proc/{id}/comm")).unwrap_or_default();
    let name = name.trim();
    let line = std::fs::read(format!("/proc/{id}/cmdline")).unwrap_or_default();
    let line: String = String::from_utf8_lossy(&line)
        .split('\0')
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(LINE)
        .collect();
    let name = if name.is_empty() { "?" } else { name };
    if line.is_empty() {
        format!("{name} ({id})")
    } else {
        format!("{name} ({id}: {line})")
    }
}

/// This process's children, as the kernel lists them for each of its
/// threads (`/proc/self/task/<tid>/children`).
#[must_use]
pub fn children() -> Vec<Pid> {
    children_in(std::path::Path::new("/proc/self/task"))
}

/// The children listed under `tasks`, a process's directory of threads:
/// none where it cannot be read.
#[must_use]
pub fn children_in(tasks: &std::path::Path) -> Vec<Pid> {
    let Ok(tasks) = std::fs::read_dir(tasks) else {
        return Vec::new();
    };
    tasks
        .filter_map(Result::ok)
        .filter_map(|task| std::fs::read_to_string(task.path().join("children")).ok())
        .flat_map(|listed| {
            listed
                .split_whitespace()
                .filter_map(|pid| pid.parse().ok())
                .filter_map(Pid::from_raw)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Whether a process the kernel says so of -- `stat`, its
/// `/proc/<pid>/stat`, and `status`, its `/proc/<pid>/status` -- is ending
/// already: ended and not yet reaped (state `Z`, or `X` as it is), begun to
/// end (`PF_EXITING`), or killed, its `SIGKILL` not yet taken (pending for
/// it or for its whole thread group). A process the kernel ends whatever it
/// does outlives nothing; a text that does not read so says it runs.
#[must_use]
pub fn ending_by(stat: &str, status: &str) -> bool {
    // The fields after the name, which may hold any character but ends
    // with the last `)`: the state first, the flags the seventh.
    let fields: Vec<&str> = stat
        .rsplit_once(')')
        .map_or_else(Vec::new, |(_, rest)| rest.split_whitespace().collect());
    let ended = matches!(fields.first(), Some(&("Z" | "X")));
    let exiting = fields
        .get(6)
        .and_then(|flags| flags.parse::<u64>().ok())
        .is_some_and(|flags| flags & EXITING != 0);
    let killed = status.lines().any(|line| {
        ["SigPnd:", "ShdPnd:"].iter().any(|mask| {
            line.strip_prefix(mask)
                .and_then(|bits| u64::from_str_radix(bits.trim(), 16).ok())
                .is_some_and(|bits| bits & KILL_PENDING != 0)
        })
    });
    ended || exiting || killed
}

/// Whether the child `pid` is ending already, as the kernel says it now:
/// each of its threads ending ([`ending_by`]) -- a thread-group leader that
/// ended alone (`pthread_exit(3)`) while another thread of it runs is no
/// process that ends. Each thread is read as `stat`, then `status`, then
/// `stat` again: the kernel takes a `SIGKILL` off the pending ones as it
/// begins to act on it and marks the thread as ending a little later
/// (`get_signal`, then `do_exit`'s `exit_signals`), and a thread read in
/// between by one look would read as running; the second `stat` finds it
/// marked. A thread whose files are gone has ended; a process with no
/// thread to read is read whole, and runs where that cannot be read.
#[must_use]
pub fn ending(pid: Pid) -> bool {
    ending_in(&std::path::PathBuf::from(format!(
        "/proc/{}",
        pid.as_raw_nonzero()
    )))
}

/// Whether the process whose directory of `/proc` is `process` is ending,
/// as [`ending`] says.
fn ending_in(process: &std::path::Path) -> bool {
    let threads: Vec<std::path::PathBuf> = std::fs::read_dir(process.join("task")).map_or_else(
        |_| Vec::new(),
        |tasks| {
            tasks
                .filter_map(Result::ok)
                .map(|task| task.path())
                .collect()
        },
    );
    if threads.is_empty() {
        return task_ending(process).unwrap_or(false);
    }
    threads
        .iter()
        .all(|thread| task_ending(thread).unwrap_or(true))
}

/// Whether the task whose directory of `/proc` is `task` is ending, read as
/// [`ending`] says; none where its files cannot be read.
fn task_ending(task: &std::path::Path) -> Option<bool> {
    let stat = || std::fs::read_to_string(task.join("stat")).ok();
    let before = stat()?;
    let status = std::fs::read_to_string(task.join("status")).ok()?;
    let after = stat()?;
    Some(ending_by(&before, &status) || ending_by(&after, &status))
}

/// Whether this kernel lists each task's children (`CONFIG_PROC_CHILDREN`,
/// which Debian's kernels are built with): without it no listing names a
/// child, and what a program left could not be found.
#[must_use]
pub fn listed() -> bool {
    std::path::Path::new("/proc/thread-self/children").is_file()
}

/// Every child of this process -- each orphan a reaper was handed and its
/// own, and the ones handed over as those end -- ended at once (`SIGKILL`,
/// to it and to its group where it leads one) where it still runs, waited
/// for and reaped; each that ran said to `said` as it is found, by its name
/// ([`name_of`]), and one the kernel refused to end said with why. One
/// ending already ([`ending`]) is waited for and not said. The end is the
/// kernel's word that no child is left (`ECHILD`), never an empty listing --
/// or that what is left is only what could not be ended, which is not
/// waited for: it is handed on as this process ends. Between two listings a
/// child is reaped, so that each listing is whole (the module's "The
/// listing"), and the end of each child brings the next listing, with what
/// it left. How many ran.
///
/// # Errors
///
/// What the kernel answered a wait with, but that no child is left; what
/// was found by then has been said.
pub fn ended(said: &mut dyn FnMut(&str)) -> Result<usize, Errno> {
    ended_of(&mut ThisProcess, said)
}

/// What [`ended`] asks of the kernel of a process's children, so that the
/// ending is one way, whatever the kernel answers.
trait Children {
    /// The children listed now ([`children`]).
    fn listed(&mut self) -> Vec<Pid>;
    /// Whether `child` is ending already ([`ending`]).
    fn ending(&mut self, child: Pid) -> bool;
    /// `child` said by its name ([`name_of`]).
    fn name(&mut self, child: Pid) -> String;
    /// `child` and its group, where it leads one, sent `SIGKILL`: whether
    /// the kernel took the signal to `child`.
    fn kill(&mut self, child: Pid) -> Result<(), Errno>;
    /// A child that ended, reaped: the kernel's answer to a wait for any.
    fn reaped(&mut self) -> Result<Option<Pid>, Errno>;
}

/// This process's children, as the kernel has them.
struct ThisProcess;

impl Children for ThisProcess {
    fn listed(&mut self) -> Vec<Pid> {
        children()
    }

    fn ending(&mut self, child: Pid) -> bool {
        ending(child)
    }

    fn name(&mut self, child: Pid) -> String {
        name_of(child)
    }

    fn kill(&mut self, child: Pid) -> Result<(), Errno> {
        // A child unreaped: its ID, and its group's where it leads one,
        // are its own.
        let killed = kill_process(child, Signal::KILL);
        let _ = kill_process_group(child, Signal::KILL);
        killed
    }

    fn reaped(&mut self) -> Result<Option<Pid>, Errno> {
        waitid(WaitId::All, WaitIdOptions::EXITED)
    }
}

/// [`ended`], of the children `of`.
fn ended_of(of: &mut dyn Children, said: &mut dyn FnMut(&str)) -> Result<usize, Errno> {
    let mut seen: Vec<Pid> = Vec::new();
    let mut unended: Vec<Pid> = Vec::new();
    let mut ran = 0;
    loop {
        let listed = of.listed();
        for child in &listed {
            if seen.contains(child) {
                continue;
            }
            seen.push(*child);
            if of.ending(*child) {
                continue;
            }
            ran += 1;
            let name = of.name(*child);
            match of.kill(*child) {
                Ok(()) => said(&name),
                Err(errno) => {
                    said(&format!(
                        "{name}, which could not be ended: {}",
                        atomos_error::said(&errno)
                    ));
                    unended.push(*child);
                }
            }
        }
        if !listed.is_empty() && listed.iter().all(|child| unended.contains(child)) {
            return Ok(ran);
        }
        match of.reaped() {
            // Its ID free now, and another process's next: never taken for
            // one seen.
            Ok(reaped) => seen.retain(|child| Some(*child) != reaped),
            Err(Errno::CHILD) => return Ok(ran),
            Err(errno) => return Err(errno),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Pid;

    use super::{Children, LINE, children_in, ended_of, ending_by, ending_in, name_of};

    /// Verifies: REQ-CI-672. Technique: partition. Oracle: specification.
    /// Threads with children, one with none, one that ended between the
    /// listing and the read, and no directory of threads at all.
    #[test]
    fn every_thread_s_children_are_read_and_none_where_there_are_no_threads() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let tasks = directory.path().join("task");
        assert_eq!(children_in(&tasks), Vec::new());
        for (thread, listed) in [("7", "12 13 "), ("8", "14"), ("9", "")] {
            std::fs::create_dir_all(tasks.join(thread)).expect("made");
            std::fs::write(tasks.join(thread).join("children"), listed).expect("written");
        }
        // A thread that ended between the listing and the read.
        std::fs::create_dir_all(tasks.join("10")).expect("made");
        let mut read = children_in(&tasks);
        read.sort();
        assert_eq!(
            read,
            [12, 13, 14]
                .into_iter()
                .filter_map(Pid::from_raw)
                .collect::<Vec<_>>()
        );
    }

    /// Verifies: REQ-CI-672. Technique: partition. Oracle: specification.
    /// This process, a child whose command line is longer than is said and
    /// holds a control character, and no process at all.
    #[test]
    fn a_process_is_named_as_the_kernel_names_it_or_by_its_id_alone() {
        let own = Pid::from_child(std::process::id()).expect("an ID");
        let comm = std::fs::read_to_string("/proc/self/comm").expect("read");
        // Its program's path, as far as the line is said: a build directory
        // as deep as coverage's is longer than that.
        let program: String = std::env::args()
            .next()
            .expect("its program")
            .chars()
            .take(LINE)
            .collect();
        let named = name_of(own);
        assert!(
            named.starts_with(&format!(
                "{} ({}: {program}",
                comm.trim(),
                std::process::id()
            )),
            "{named}"
        );
        // A command line longer than is said, cut, and a control character
        // in it kept, which the display escapes as it escapes every text.
        let long = format!("a\x1b{}", "b".repeat(LINE));
        let mut child = atomos_testkit::run::command("/bin/sh")
            .args(["-c", "echo; read _", &long])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("started");
        // Its first line said: the shell runs, its exec done.
        let mut first = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.take_output().expect("its output")),
            &mut first,
        )
        .expect("read");
        let pid = child.id().expect("an ID, not yet reaped");
        let said = name_of(pid);
        drop(child.take_input());
        atomos_testkit::run::reaped(&mut child, atomos_testkit::timeout::Timeout::Answer)
            .expect("ended");
        let line = format!("/bin/sh -c echo; read _ {long}");
        let cut: String = line.chars().take(LINE).collect();
        assert_eq!(said, format!("sh ({pid}: {cut})"));
        // Above every pid_max the kernel allows: no such process.
        let gone = Pid::from_raw(i32::MAX).expect("an ID");
        assert_eq!(name_of(gone), format!("? ({})", i32::MAX));
    }

    /// Verifies: REQ-CI-672. Technique: decision-table. Oracle: specification.
    /// Each way the kernel says a process ends -- its state, its flag, a
    /// `SIGKILL` pending for it or for its group -- alone, and a running
    /// one: a name with a `)` and blanks in it, other signals pending, and
    /// texts that do not read.
    #[test]
    fn a_process_is_ending_where_the_kernel_says_so_and_runs_otherwise() {
        let stat = |state: &str, flags: u64| {
            format!("42 (a (b) c) {state} 1 42 42 0 -1 {flags} 0 0 0 0 1 2 0 0 20 0 1 0 5")
        };
        let status = |pending: &str, shared: &str| {
            format!("Name:\ta (b) c\nState:\tS\nSigPnd:\t{pending}\nShdPnd:\t{shared}\n")
        };
        let quiet = status("0000000000000000", "0000000000000000");
        // Running: asleep, with signals other than SIGKILL pending.
        assert!(!ending_by(&stat("S", 4_194_560), &quiet));
        assert!(!ending_by(
            &stat("R", 0),
            &status("0000000000004002", "0000000000000080")
        ));
        // Ended, not yet reaped, or as it is reaped.
        assert!(ending_by(&stat("Z", 0), &quiet));
        assert!(ending_by(&stat("X", 0), &quiet));
        // Begun to end.
        assert!(ending_by(&stat("R", 4_194_564), &quiet));
        // Killed: for it, or for its whole thread group.
        assert!(ending_by(
            &stat("S", 0),
            &status("0000000000000100", "0000000000000000")
        ));
        assert!(ending_by(
            &stat("D", 0),
            &status("0000000000000000", "0000000000000102")
        ));
        // What does not read: no name's end, no flags, masks of no number.
        assert!(!ending_by("42 no-name S", &quiet));
        assert!(!ending_by(
            "42 (x) S 1 42 42 0 -1 many",
            &status("many", "--")
        ));
    }

    /// A process's children as a test scripts them: each listing in turn,
    /// the last again once they are used up; the ones ending already; the
    /// ones the kernel refuses a signal; each wait's answer in turn,
    /// `EINVAL` once they are used up -- a wait no case asks.
    struct Scripted {
        listings: VecDeque<Vec<Pid>>,
        ending: Vec<Pid>,
        refused: Vec<Pid>,
        waits: VecDeque<Result<Option<Pid>, Errno>>,
        killed: Vec<Pid>,
    }

    impl Children for Scripted {
        fn listed(&mut self) -> Vec<Pid> {
            if self.listings.len() > 1 {
                self.listings.pop_front().unwrap_or_default()
            } else {
                self.listings.front().cloned().unwrap_or_default()
            }
        }

        fn ending(&mut self, child: Pid) -> bool {
            self.ending.contains(&child)
        }

        fn name(&mut self, child: Pid) -> String {
            format!("p{}", child.as_raw_nonzero())
        }

        fn kill(&mut self, child: Pid) -> Result<(), Errno> {
            self.killed.push(child);
            if self.refused.contains(&child) {
                Err(Errno::PERM)
            } else {
                Ok(())
            }
        }

        fn reaped(&mut self) -> Result<Option<Pid>, Errno> {
            self.waits.pop_front().unwrap_or(Err(Errno::INVAL))
        }
    }

    fn pid(raw: i32) -> Pid {
        Pid::from_raw(raw).expect("a process ID")
    }

    /// `script`'s children ended: what was said, what the ending answered,
    /// which were sent the signal.
    fn ended_by(mut script: Scripted) -> (Vec<String>, Result<usize, Errno>, Vec<Pid>) {
        let mut said = Vec::new();
        let answer = ended_of(&mut script, &mut |name| said.push(name.to_owned()));
        (said, answer, script.killed)
    }

    /// Verifies: REQ-CI-672. Technique: state transition. Oracle:
    /// specification. A child left running, said and ended, and the one it
    /// handed over as it ended found by the next listing; one ending
    /// already, waited for and not said; one the kernel refuses the signal,
    /// said with why and not waited for; a wait the kernel refuses, its
    /// answer.
    #[test]
    fn each_child_left_is_said_and_ended_until_the_kernel_says_none_is_left() {
        let [left, handed, ending] = [7, 8, 9].map(pid);
        // Left, then what it handed over, then none: the kernel's ECHILD.
        let (said, answer, killed) = ended_by(Scripted {
            listings: VecDeque::from([vec![left], vec![handed], vec![]]),
            ending: vec![],
            refused: vec![],
            waits: VecDeque::from([Ok(Some(left)), Ok(Some(handed)), Err(Errno::CHILD)]),
            killed: vec![],
        });
        assert_eq!(
            (said, answer, killed),
            (
                vec!["p7".to_owned(), "p8".to_owned()],
                Ok(2),
                vec![left, handed]
            )
        );
        // Ending already: reaped, neither said nor signalled, and listed
        // again, still unreaped, after the one beside it was reaped: seen.
        let (said, answer, killed) = ended_by(Scripted {
            listings: VecDeque::from([vec![ending, left], vec![ending], vec![]]),
            ending: vec![ending],
            refused: vec![],
            waits: VecDeque::from([Ok(Some(left)), Ok(Some(ending)), Err(Errno::CHILD)]),
            killed: vec![],
        });
        assert_eq!(
            (said, answer, killed),
            (vec!["p7".to_owned()], Ok(1), vec![left])
        );
        // Refused: said with why, and with only it left, not waited for.
        let (said, answer, _) = ended_by(Scripted {
            listings: VecDeque::from([vec![left]]),
            ending: vec![],
            refused: vec![left],
            waits: VecDeque::new(),
            killed: vec![],
        });
        assert_eq!(
            (said, answer),
            (
                vec![format!(
                    "p7, which could not be ended: {}",
                    atomos_error::said(&Errno::PERM)
                )],
                Ok(1)
            )
        );
        // A wait the kernel refuses: its answer, after what was found.
        let (said, answer, _) = ended_by(Scripted {
            listings: VecDeque::from([vec![left]]),
            ending: vec![],
            refused: vec![],
            waits: VecDeque::from([Err(Errno::INTR)]),
            killed: vec![],
        });
        assert_eq!((said, answer), (vec!["p7".to_owned()], Err(Errno::INTR)));
    }

    /// Verifies: REQ-CI-672. Technique: decision table. Oracle:
    /// specification. A process read thread by thread: ending where each
    /// thread is, a thread whose files are gone counted as ended; one
    /// without threads to read read whole, and running where that cannot
    /// be read either.
    #[test]
    fn a_process_is_ending_where_each_of_its_threads_is() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let process = directory.path();
        let quiet = "SigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\n";
        let write = |task: &std::path::Path, state: &str| {
            std::fs::create_dir_all(task).expect("made");
            std::fs::write(
                task.join("stat"),
                format!("7 (sleep) {state} 1 7 7 0 -1 0 0"),
            )
            .expect("written");
            std::fs::write(task.join("status"), quiet).expect("written");
        };
        // Nothing to read: running.
        assert!(!ending_in(process));
        // No threads to read, the process whole: as it says.
        write(process, "Z");
        assert!(ending_in(process));
        // A thread running keeps it running, the process's own word aside.
        write(&process.join("task").join("7"), "S");
        assert!(!ending_in(process));
        // Each thread ended, or gone with its files.
        write(&process.join("task").join("7"), "Z");
        std::fs::create_dir_all(process.join("task").join("8")).expect("made");
        assert!(ending_in(process));
        // A thread whose files are gone in part: ended.
        write(&process.join("task").join("9"), "R");
        std::fs::remove_file(process.join("task").join("9").join("status")).expect("removed");
        assert!(ending_in(process));
    }
}

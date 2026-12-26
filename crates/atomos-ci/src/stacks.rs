// SPDX-License-Identifier: Apache-2.0

//! What a test program's processes were doing when a bound cut it
//! (roadmap M0.465; the coordinator, 2026-12-26): for every process of its
//! group and every thread of each, as the kernel says them under `/proc`,
//! its name (`comm`), its state (`stat`), where it waits (`wchan`), the
//! system call it is in (`syscall`: its number and arguments, `running`,
//! or `-1` outside one) and its kernel stack (`stack`) where `/proc` lets
//! the runner's own user read it. `ci/test-programs.py` asks for it through
//! the CI's driver (`cargo xtask stacks <group>`) before it sends the first
//! signal, and keeps it in the step's log after the program's output:
//! before, a hang left only what its tests had said (train A's coverage
//! hang of 2026-12-26 left argument lists alone).
//!
//! **Bounded, never failing.** The reading runs in a thread of its own and
//! is waited for [`BOUND`] at most: a process stuck in the kernel can hold
//! a lock that reading some of its files waits for, and a record must not
//! hang where the program it records did. What it had read by then is
//! said, and that it was cut. A file that cannot be read -- the process
//! ended meanwhile, or `/proc` refuses it -- is said with why, and never
//! fails the record. No command line is read: reading it takes the
//! process's memory map lock, which a hung process may hold.

use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_output::Output;

/// How long the record may take: a hang is ended the moment its record is
/// read, and the record waits for no process.
pub const BOUND: Duration = Duration::from_secs(2);

/// The record's last line: what its reader waits for, never the end of the
/// driver's output, which a thread of the driver the kernel holds in a read
/// keeps open past the driver's end.
pub const END: &str = "the record ends here";

/// What the task says when its arguments are not one process group.
pub const USAGE: &str =
    "stacks takes a process group's ID: what each of its processes and threads does now";

/// The task `stacks <group>`: the record of the process group `group` under
/// `/proc`, within [`BOUND`], on standard output, [`END`] its last line.
pub fn main(arguments: &[String]) -> ExitCode {
    answered(Path::new("/proc"), arguments)
}

/// [`main`] with the kernel's process tree at `processes`.
fn answered(processes: &Path, arguments: &[String]) -> ExitCode {
    let [group] = arguments else {
        Output::new(false).error(USAGE);
        return ExitCode::from(crate::task::USAGE);
    };
    let Some(group) = group.parse::<u32>().ok().filter(|group| *group > 0) else {
        Output::new(false).error(USAGE);
        return ExitCode::from(crate::task::USAGE);
    };
    let processes = processes.to_path_buf();
    let record = recorded(BOUND, move |said| read(&processes, group, said));
    atomos_output::answer(&format!("{record}{END}\n"));
    ExitCode::SUCCESS
}

/// The lines `reading` says, a line each call, gathered for `bound` at
/// most: where it has not ended by then, the lines it said, and that the
/// record was cut there.
pub fn recorded(bound: Duration, reading: impl FnOnce(&dyn Fn(String)) + Send + 'static) -> String {
    let (said, heard) = mpsc::channel::<String>();
    // Never joined: a reader the kernel holds in a read ends when it lets
    // go, and the record does not wait for it.
    std::thread::spawn(move || reading(&|line| drop(said.send(line))));
    let mut record = String::new();
    let until = Instant::now() + bound;
    loop {
        match heard.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(line) => {
                record.push_str(&line);
                record.push('\n');
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return record,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = writeln!(
                    record,
                    "the record was cut at its bound of {}: what it had not read by then is missing",
                    atomos_output::duration(bound)
                );
                return record;
            }
        }
    }
}

/// Says, a line each, every process of the group `group` under
/// `processes` -- in the order of their IDs -- and each of its threads.
pub fn read(processes: &Path, group: u32, said: &dyn Fn(String)) {
    let listed = match std::fs::read_dir(processes) {
        Ok(listed) => listed,
        Err(error) => {
            said(format!(
                "{} could not be read: {}",
                processes.display(),
                atomos_error::said(&error)
            ));
            return;
        }
    };
    let mut members: Vec<u32> = listed
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            // A process that ended since it was listed is in no group.
            std::fs::read_to_string(processes.join(pid.to_string()).join("stat"))
                .ok()
                .and_then(|stat| stat_fields(&stat).map(|(_, group)| group))
                == Some(group)
        })
        .collect();
    members.sort_unstable();
    if members.is_empty() {
        said(format!("no process of group {group} is left"));
    }
    for pid in members {
        said(format!("process {pid}"));
        let tasks = processes.join(pid.to_string()).join("task");
        let mut threads: Vec<u32> = match std::fs::read_dir(&tasks) {
            Ok(listed) => listed
                .filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
                .collect(),
            Err(error) => {
                said(format!(
                    "  its threads could not be read: {}",
                    atomos_error::said(&error)
                ));
                continue;
            }
        };
        threads.sort_unstable();
        for thread in threads {
            thread_said(&tasks.join(thread.to_string()), thread, said);
        }
    }
}

/// Says the thread `thread` whose directory is `directory`: a line of its
/// name, state, wait channel and system call, then its kernel stack.
fn thread_said(directory: &Path, thread: u32, said: &dyn Fn(String)) {
    let file = |name: &str| {
        std::fs::read_to_string(directory.join(name))
            .map_err(|error| format!("{name} unreadable: {}", atomos_error::said(&error)))
    };
    // A thread names itself (PR_SET_NAME): its control characters are said
    // escaped, so that no name makes a line of a log of its own.
    let name = file("comm").map_or_else(
        |why| why,
        |name| name.trim_end_matches('\n').escape_debug().to_string(),
    );
    let state = file("stat").map_or_else(
        |why| why,
        |stat| stat_fields(&stat).map_or_else(|| "no state".to_owned(), |(state, _)| state),
    );
    let waits = file("wchan").map_or_else(
        |why| why,
        |wchan| match wchan.trim() {
            "" | "0" => "waiting in nothing".to_owned(),
            channel => format!("waiting in {channel}"),
        },
    );
    let call =
        file("syscall").map_or_else(|why| why, |call| format!("system call {}", call.trim()));
    said(format!(
        "  thread {thread} ({name}): state {state}, {waits}, {call}"
    ));
    match file("stack") {
        Ok(stack) => {
            for frame in stack.lines() {
                said(format!("    {frame}"));
            }
        }
        Err(why) => said(format!("    {why}")),
    }
}

/// The state and the process group a `stat` line says: the first and third
/// fields after the name, whose parentheses may hold any character.
fn stat_fields(stat: &str) -> Option<(String, u32)> {
    let (_, after) = stat.rsplit_once(')')?;
    let mut fields = after.split_whitespace();
    let state = fields.next()?.to_owned();
    let group = fields.nth(1)?.parse().ok()?;
    Some((state, group))
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::ExitCode;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{BOUND, answered, read, recorded, stat_fields};

    /// The lines [`read`] says of `group` under `processes`, gathered.
    fn record(processes: &Path, group: u32) -> String {
        let processes = processes.to_path_buf();
        recorded(BOUND, move |said| read(&processes, group, said))
    }

    /// Lays a thread's files under `processes/<pid>/task/<tid>`, each of
    /// `files` a name and its text, and the process's own `stat`.
    fn lay(processes: &Path, pid: u32, tid: u32, files: &[(&str, &str)]) {
        let thread = processes
            .join(pid.to_string())
            .join("task")
            .join(tid.to_string());
        std::fs::create_dir_all(&thread).expect("a thread's directory");
        for (name, text) in files {
            std::fs::write(thread.join(name), text).expect("a thread's file");
        }
        if let Some((_, stat)) = files.iter().find(|(name, _)| *name == "stat") {
            std::fs::write(processes.join(pid.to_string()).join("stat"), stat)
                .expect("a process's stat");
        }
    }

    // Requirement: M0.465 as the coordinator asked it on 2026-12-26 -- for
    // each process of a cut program's group and each thread: its name,
    // state, wait channel, system call and kernel stack, an unreadable file
    // said and never a failure. Technique: partition (a member with every
    // file, one whose stack and system call are refused, a thread whose
    // name holds parentheses, another group's process, an entry that is no
    // process, a process gone since it was listed). Oracle: the kernel's
    // file forms (proc(5)), worked by hand.
    #[test]
    fn each_thread_of_each_process_of_the_group_is_said_and_no_other() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let processes = directory.path();
        lay(
            processes,
            100,
            100,
            &[
                ("comm", "sh\n"),
                ("stat", "100 (sh) S 1 100 100 0 -1\n"),
                ("wchan", "do_wait"),
                (
                    "syscall",
                    "61 0xffffffff 0x7ffd 0x0 0x0 0x0 0x0 0x7ffd 0x7f12\n",
                ),
                (
                    "stack",
                    "[<0>] do_wait+0x5c/0xe0\n[<0>] kernel_wait4+0xa6/0x150\n",
                ),
            ],
        );
        lay(
            processes,
            101,
            101,
            &[
                ("comm", "sleep\n"),
                ("stat", "101 (sleep) S 100 100 100 0 -1\n"),
                ("wchan", "hrtimer_nanosleep"),
            ],
        );
        lay(
            processes,
            101,
            102,
            &[
                ("comm", "a (b)\nFAILED: c\n"),
                ("stat", "102 (a (b) c) D 100 100 100 0 -1\n"),
                ("wchan", "0"),
                ("syscall", "running\n"),
                ("stack", ""),
            ],
        );
        lay(
            processes,
            200,
            200,
            &[
                ("comm", "other\n"),
                ("stat", "200 (other) R 1 200 200 0 -1\n"),
            ],
        );
        std::fs::create_dir_all(processes.join("self")).expect("an entry of no process");
        std::fs::create_dir_all(processes.join("300")).expect("a process gone since");
        assert_eq!(
            record(processes, 100),
            "process 100\n\
             \x20 thread 100 (sh): state S, waiting in do_wait, system call 61 0xffffffff \
             0x7ffd 0x0 0x0 0x0 0x0 0x7ffd 0x7f12\n\
             \x20   [<0>] do_wait+0x5c/0xe0\n\
             \x20   [<0>] kernel_wait4+0xa6/0x150\n\
             process 101\n\
             \x20 thread 101 (sleep): state S, waiting in hrtimer_nanosleep, syscall \
             unreadable: No such file or directory (os error 2)\n\
             \x20   stack unreadable: No such file or directory (os error 2)\n\
             \x20 thread 102 (a (b)\\nFAILED: c): state D, waiting in nothing, system call running\n"
        );
    }

    // Requirement: an unreadable record is said, never a failure.
    // Technique: partition (no member left; a tree that cannot be read; a
    // process whose threads cannot be read; a thread with no files).
    // Oracle: the record's wording.
    #[test]
    fn what_cannot_be_read_is_said() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let processes = directory.path();
        assert_eq!(record(processes, 7), "no process of group 7 is left\n");
        let missing = processes.join("missing");
        assert!(
            record(&missing, 7).starts_with(&format!("{} could not be read: ", missing.display())),
            "{}",
            record(&missing, 7)
        );
        std::fs::create_dir_all(processes.join("7")).expect("a process");
        std::fs::write(processes.join("7").join("stat"), "7 (x) S 1 7 7\n").expect("its stat");
        let said = record(processes, 7);
        assert!(
            said.starts_with("process 7\n  its threads could not be read: "),
            "{said}"
        );
        std::fs::create_dir_all(processes.join("7").join("task").join("7")).expect("a thread");
        assert_eq!(
            record(processes, 7),
            "process 7\n\
             \x20 thread 7 (comm unreadable: No such file or directory (os error 2)): state stat \
             unreadable: No such file or directory (os error 2), wchan unreadable: No such file \
             or directory (os error 2), syscall unreadable: No such file or directory (os error \
             2)\n\
             \x20   stack unreadable: No such file or directory (os error 2)\n"
        );
        std::fs::write(
            processes.join("7").join("task").join("7").join("stat"),
            "7 (x)\n",
        )
        .expect("a stat of no fields");
        assert!(
            record(processes, 7).contains("state no state"),
            "{}",
            record(processes, 7)
        );
    }

    // Requirement: the record is bounded (2 s): a reader that has not
    // ended by its bound is no longer waited for, and the record says it
    // was cut. Technique: boundary (a bound of nothing, a reader that
    // waits for good -- deterministic: it says nothing the bound could
    // race). Oracle: the record's wording.
    #[test]
    fn a_reader_past_its_bound_is_cut() {
        let (_held, waits) = mpsc::channel::<()>();
        let said = recorded(Duration::ZERO, move |_| {
            // Waits until the test has ended: never within the bound.
            let _ = waits.recv();
        });
        assert_eq!(
            said,
            "the record was cut at its bound of 0.0 s: what it had not read by then is missing\n"
        );
    }

    // Requirement: the record reads the kernel's own tree. Technique:
    // scenario (this test's own process group under /proc). Oracle: the
    // kernel's: this process is a member, its threads said with a state.
    #[test]
    fn the_kernel_s_tree_names_this_process_and_its_threads() {
        let stat = std::fs::read_to_string("/proc/self/stat").expect("its own stat");
        let (_, group) = stat_fields(&stat).expect("its own group");
        let said = record(Path::new("/proc"), group);
        assert!(
            said.contains(&format!("process {}\n", std::process::id())),
            "{said}"
        );
        assert!(
            said.contains("  thread ") && said.contains(": state "),
            "{said}"
        );
    }

    // Requirement: the task's arguments are one process group's ID.
    // Technique: partition (none, two, no number, nought, a group).
    // Oracle: the driver's usage status.
    #[test]
    fn the_task_takes_one_process_group() {
        let usage = ExitCode::from(crate::task::USAGE);
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        let processes = Path::new("/nonexistent-processes");
        assert_eq!(answered(processes, &words(&[])), usage);
        assert_eq!(answered(processes, &words(&["1", "2"])), usage);
        assert_eq!(answered(processes, &words(&["one"])), usage);
        assert_eq!(answered(processes, &words(&["0"])), usage);
        assert_eq!(answered(processes, &words(&["4242"])), ExitCode::SUCCESS);
        assert_eq!(
            crate::task::main(["xtask", "stacks"].map(Into::into).to_vec()),
            usage
        );
    }
}

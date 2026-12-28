// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! What the kernel says under `/proc` of a process group's processes and
//! their threads (`proc_pid(5)`): the processes of a group, a process's
//! `stat`, the threads of a process and its children, the calling thread,
//! and a thread's files -- its name (`comm`), its `stat`, its scheduling
//! (`schedstat`), its children (`children`), where it waits (`wchan`), the
//! system call it is in (`syscall`) and its kernel stack (`stack`) -- each
//! as the kernel wrote it, and a thread's time on a processor and waiting
//! for one (`schedstat`) as its line says it ([`Scheduled`]), read where
//! `/proc` lets the caller's own user read it and the kernel's answer said
//! where not; and the fields of a `stat` line ([`stat_field`]). The CI's
//! test runner reads them of a program its deadline cut, before the first
//! signal (roadmap M0.465), and [`crate::accounting`] reads every count of
//! a process's work and waits through them (the coordinator's ruling of
//! 2026-12-29: one reader of `/proc/<pid>/stat` and its threads).
//!
//! Every reader takes the process tree's root, `/proc` on a machine and a
//! directory a test lays out as one. A process that ends while it is read
//! leaves its files unreadable, and is no failure of the others: a list
//! passes over an entry it can no longer read, and a file read says the
//! kernel's answer. No command line is read here: reading it takes the
//! process's memory map lock, which a process stuck in the kernel may hold.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A file of a thread's directory, `<root>/<pid>/task/<tid>/<file>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadFile {
    /// `comm`: its name, which it chooses itself (`PR_SET_NAME`).
    Comm,
    /// `stat`: its state and its counts, after its name in parentheses.
    Stat,
    /// `wchan`: the kernel function it waits in, `0` or nothing where none.
    Wchan,
    /// `syscall`: the system call it is in, with its arguments, `running`,
    /// or `-1` outside one; ptrace's access mode is needed to read it.
    Syscall,
    /// `stack`: its kernel stack, a frame a line; `CAP_SYS_ADMIN` is needed
    /// to read it.
    Stack,
    /// `schedstat`: its time on a processor, its wait for one and its
    /// turns, the scheduler's counts (`sched-stats.rst`).
    Schedstat,
    /// `children`: the processes it started that are still its children,
    /// their IDs apart by spaces.
    Children,
}

impl ThreadFile {
    /// Its name in the thread's directory, the word the kernel gives it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Comm => "comm",
            Self::Stat => "stat",
            Self::Wchan => "wchan",
            Self::Syscall => "syscall",
            Self::Stack => "stack",
            Self::Schedstat => "schedstat",
            Self::Children => "children",
        }
    }
}

/// The field of a `stat` line that names the state: `R` running or
/// runnable, `S` asleep, `D` asleep and uninterruptible -- a disk's wait
/// among them.
pub const STATE: usize = 3;

/// The field of a `stat` line that names the process group.
const GROUP: usize = 5;

/// The field of a `stat` line that holds its flags, the kernel's `PF_*`.
const FLAGS: usize = 9;

/// Field `field` of a `stat` line (`<root>/<pid>/stat`,
/// `<root>/<pid>/task/<tid>/stat`), counted from one as `proc_pid_stat(5)`
/// counts them, from the third, [`STATE`], on: none where there is none.
/// The name, the second, is in parentheses and may hold any character --
/// so the fields are counted from the *last* `)`, as procps reads them.
#[must_use]
pub fn stat_field(written: &str, field: usize) -> Option<&str> {
    let (_, after) = written.rsplit_once(')')?;
    after.split_whitespace().nth(field.checked_sub(STATE)?)
}

/// [`stat_field`] as a number: none where it is none or no number.
#[must_use]
pub fn stat_number(written: &str, field: usize) -> Option<u64> {
    stat_field(written, field)?.parse().ok()
}

/// What a `stat` line says of its process or thread that a reader here
/// needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    /// Its state, the kernel's letter for it (`R`, `S`, `D`, ...).
    pub state: String,
    /// Its process group's ID.
    pub group: u32,
    /// Its flags, the kernel's `PF_*` of `include/linux/sched.h`.
    pub flags: u64,
}

impl Stat {
    /// The state, the process group and the flags a `stat` line says: the
    /// first, third and seventh fields after its name, which is in
    /// parentheses and may hold any character -- so the fields are counted
    /// from the *last* `)`, as procps reads them. None where the line holds
    /// no such fields.
    #[must_use]
    pub fn read(written: &str) -> Option<Self> {
        Some(Self {
            state: stat_field(written, STATE)?.to_owned(),
            group: stat_field(written, GROUP)?.parse().ok()?,
            flags: stat_field(written, FLAGS)?.parse().ok()?,
        })
    }
}

/// What a thread's `schedstat` line says (`proc_pid(5)`, the kernel's
/// `Documentation/scheduler/sched-stats.rst`): the time it ran on a
/// processor and the time it waited on a run queue for one, each the
/// line's number of nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scheduled {
    /// Its time on a processor, the line's first number.
    pub ran: Duration,
    /// Its time waiting for a processor, the line's second number.
    pub waited: Duration,
}

impl Scheduled {
    /// The times a `schedstat` line says: its first two numbers, in
    /// nanoseconds. None where the line holds no such numbers.
    #[must_use]
    pub fn read(written: &str) -> Option<Self> {
        let mut numbers = written.split_whitespace().map(str::parse::<u64>);
        let ran = numbers.next()?.ok()?;
        let waited = numbers.next()?.ok()?;
        Some(Self {
            ran: Duration::from_nanos(ran),
            waited: Duration::from_nanos(waited),
        })
    }
}

/// The entries of `directory` named by a number -- the processes of the
/// root, the threads of a process's `task` -- the lowest first.
///
/// # Errors
///
/// What the kernel answered where `directory` cannot be listed.
fn numbered(directory: &Path) -> Result<Vec<u32>, io::Error> {
    let mut numbers: Vec<u32> = std::fs::read_dir(directory)?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .collect();
    numbers.sort_unstable();
    Ok(numbers)
}

/// The processes of the group `group` under `root`, the lowest ID first:
/// each whose own `stat` names the group. One that ended since the root
/// was listed is in no group.
///
/// # Errors
///
/// What the kernel answered where `root` cannot be listed.
pub fn of_group(root: &Path, group: u32) -> Result<Vec<u32>, io::Error> {
    Ok(numbered(root)?
        .into_iter()
        .filter(|pid| {
            std::fs::read_to_string(root.join(pid.to_string()).join("stat"))
                .ok()
                .and_then(|stat| Stat::read(&stat))
                .is_some_and(|stat| stat.group == group)
        })
        .collect())
}

/// The `stat` of the process `pid` under `root`, as the kernel wrote it:
/// the counts of every thread it has and had, and of its reaped children.
///
/// # Errors
///
/// What the kernel answered: the process ended.
pub fn process_stat(root: &Path, pid: u32) -> Result<String, io::Error> {
    std::fs::read_to_string(root.join(pid.to_string()).join("stat"))
}

/// The children of the process `pid` under `root`, through every one of
/// its threads ([`ThreadFile::Children`]): none where it is gone, and a
/// thread that ended while it was read passed over.
#[must_use]
pub fn children(root: &Path, pid: u32) -> Vec<u32> {
    threads(root, pid)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|thread| thread_file(root, pid, thread, ThreadFile::Children).ok())
        .flat_map(|listed| {
            listed
                .split_ascii_whitespace()
                .filter_map(|child| child.parse().ok())
                .collect::<Vec<u32>>()
        })
        .collect()
}

/// The ID of the calling thread, as `<root>/thread-self` names it
/// (`<pid>/task/<tid>`).
///
/// # Errors
///
/// What the kernel answered where the link cannot be read, and
/// [`io::ErrorKind::InvalidData`] where it names no thread by a number.
pub fn calling_thread(root: &Path) -> Result<u32, io::Error> {
    let named = std::fs::read_link(root.join("thread-self"))?;
    named
        .file_name()
        .and_then(|name| name.to_str()?.parse().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} names no thread", named.display()),
            )
        })
}

/// The directory of the threads of the process `pid` under `root`.
fn tasks(root: &Path, pid: u32) -> PathBuf {
    root.join(pid.to_string()).join("task")
}

/// The threads of the process `pid` under `root`, the lowest ID first.
///
/// # Errors
///
/// What the kernel answered where its threads cannot be listed: it ended,
/// or `/proc` hides it.
pub fn threads(root: &Path, pid: u32) -> Result<Vec<u32>, io::Error> {
    numbered(&tasks(root, pid))
}

/// The file `file` of the thread `thread` of the process `pid` under
/// `root`, as the kernel wrote it.
///
/// # Errors
///
/// What the kernel answered: the thread ended, or `/proc` refuses the
/// caller's user the file (`stack`, `syscall`).
pub fn thread_file(
    root: &Path,
    pid: u32,
    thread: u32,
    file: ThreadFile,
) -> Result<String, io::Error> {
    std::fs::read_to_string(tasks(root, pid).join(thread.to_string()).join(file.word()))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        STATE, Scheduled, Stat, ThreadFile, calling_thread, children, of_group, process_stat,
        stat_field, stat_number, thread_file, threads,
    };

    /// Verifies: REQ-CI-612. Technique: syntax. Oracle: specification.
    /// `proc_pid_stat(5)`: a name with spaces and parentheses, the fields
    /// after it, lines cut before the group and before the flags, a group
    /// and flags that are no number.
    #[test]
    fn a_stat_line_is_read_from_its_name_s_last_parenthesis() {
        assert_eq!(
            Stat::read("102 (a (b) c) D 100 77 100 0 -1 4194372 90 0 0 0\n"),
            Some(Stat {
                state: "D".to_owned(),
                group: 77,
                flags: 4_194_372
            })
        );
        assert_eq!(
            Stat::read("7 (x) S 1 7 7 0 -1 64\n").map(|stat| (stat.group, stat.flags)),
            Some((7, 64))
        );
        assert_eq!(Stat::read("7 (x)\n"), None);
        assert_eq!(Stat::read("7 (x) S 1\n"), None);
        assert_eq!(Stat::read("7 (x) S 1 seven 7 0 -1 64\n"), None);
        assert_eq!(Stat::read("7 (x) S 1 7 7 0 -1\n"), None);
        assert_eq!(Stat::read("7 (x) S 1 7 7 0 -1 x 90\n"), None);
        assert_eq!(Stat::read("no name at all"), None);
    }

    /// Verifies: REQ-CI-612. Technique: syntax. Oracle: specification.
    /// `schedstat`: its first two numbers in nanoseconds, the third
    /// passed over; a line short of them or holding no number there.
    #[test]
    fn a_schedstat_line_is_read_as_its_first_two_numbers() {
        let nanoseconds =
            |scheduled: Scheduled| (scheduled.ran.as_nanos(), scheduled.waited.as_nanos());
        assert_eq!(Scheduled::read("5 7 1\n").map(nanoseconds), Some((5, 7)));
        assert_eq!(
            Scheduled::read(&format!("{} 0 1", u64::MAX)).map(nanoseconds),
            Some((u128::from(u64::MAX), 0))
        );
        assert_eq!(Scheduled::read("5"), None);
        assert_eq!(Scheduled::read("x 7"), None);
        assert_eq!(Scheduled::read("5 x"), None);
        assert_eq!(Scheduled::read(""), None);
    }

    /// Technique: syntax. Oracle: `proc_pid_stat(5)` -- fields counted
    /// from one, the name the second, every field after the name's last
    /// parenthesis.
    #[test]
    fn a_stat_s_fields_are_counted_from_the_name_s_last_parenthesis() {
        let fields: Vec<String> = (3..=52).map(|field| field.to_string()).collect();
        let line = format!("4711 (a (b) c) {}\n", fields.join(" ")).replacen(" 3 ", " D ", 1);
        assert_eq!(stat_field(&line, STATE), Some("D"));
        assert_eq!(stat_number(&line, 5), Some(5));
        assert_eq!(stat_number(&line, 52), Some(52));
        assert_eq!(stat_number(&line, STATE), None, "a state is no number");
        assert_eq!(stat_field(&line, 2), None, "the name is not counted");
        assert_eq!(stat_field(&line, 53), None);
        assert_eq!(stat_field("no name", 5), None);
    }

    /// Verifies: REQ-CI-612. Technique: partition. Oracle: specification.
    /// A laid tree: two processes of a group, one of another, an entry of
    /// no process, a process without a `stat`; a thread's files read, one
    /// it does not have refused with the kernel's answer.
    #[test]
    fn a_group_s_processes_and_their_threads_files_are_read() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        for (pid, stat) in [
            (12, "12 (sh) S 1 12 12 0 -1 4194560\n"),
            (3, "3 (a (b)) R 12 12 12 0 -1 4194560\n"),
            (40, "40 (other) S 1 40 40 0 -1 4194560\n"),
        ] {
            let thread = root
                .join(pid.to_string())
                .join("task")
                .join(pid.to_string());
            std::fs::create_dir_all(&thread).expect("a thread's directory");
            std::fs::write(root.join(pid.to_string()).join("stat"), stat).expect("its stat");
            std::fs::write(thread.join("comm"), "sh\n").expect("its name");
        }
        std::fs::create_dir_all(root.join("self")).expect("an entry of no process");
        std::fs::create_dir_all(root.join("9")).expect("a process gone since");
        std::fs::create_dir_all(root.join("12").join("task").join("13")).expect("a thread");
        assert_eq!(of_group(root, 12).expect("listed"), vec![3, 12]);
        assert_eq!(of_group(root, 5).expect("listed"), Vec::<u32>::new());
        assert!(of_group(&root.join("missing"), 12).is_err());
        assert_eq!(threads(root, 12).expect("listed"), vec![12, 13]);
        assert!(threads(root, 9).is_err());
        assert_eq!(
            thread_file(root, 12, 12, ThreadFile::Comm).expect("read"),
            "sh\n"
        );
        assert_eq!(
            thread_file(root, 12, 12, ThreadFile::Stack)
                .expect_err("no stack laid")
                .kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(
            [
                ThreadFile::Comm,
                ThreadFile::Stat,
                ThreadFile::Wchan,
                ThreadFile::Syscall,
                ThreadFile::Stack
            ]
            .map(ThreadFile::word),
            ["comm", "stat", "wchan", "syscall", "stack"]
        );
        // A process's children, through each of its threads, and none of
        // one gone.
        std::fs::write(
            root.join("12").join("task").join("12").join("children"),
            "20 21 ",
        )
        .expect("its children");
        std::fs::write(
            root.join("12").join("task").join("13").join("children"),
            "22",
        )
        .expect("its children");
        assert_eq!(children(root, 12), vec![20, 21, 22]);
        assert_eq!(children(root, 9), Vec::<u32>::new());
        assert_eq!(
            process_stat(root, 40).expect("read"),
            "40 (other) S 1 40 40 0 -1 4194560\n"
        );
        assert!(process_stat(root, 9).is_err());
        assert_eq!(
            [ThreadFile::Schedstat, ThreadFile::Children].map(ThreadFile::word),
            ["schedstat", "children"]
        );
        // A link that names no thread by a number.
        std::os::unix::fs::symlink("12/task/nobody", root.join("thread-self")).expect("a link");
        assert_eq!(
            calling_thread(root).expect_err("no number").kind(),
            std::io::ErrorKind::InvalidData
        );
        assert!(calling_thread(&root.join("missing")).is_err());
    }

    /// Verifies: REQ-CI-612. Technique: scenario. Oracle: observation.
    /// The kernel's own tree: this test's process is of its own group, its
    /// threads are listed, and each one's `stat` and name are read.
    #[test]
    fn the_kernel_s_tree_names_this_process_and_its_threads() {
        let root = Path::new("/proc");
        let own = std::process::id();
        let stat = std::fs::read_to_string("/proc/self/stat").expect("its own stat");
        let group = Stat::read(&stat).expect("its own fields").group;
        assert!(of_group(root, group).expect("listed").contains(&own));
        let listed = threads(root, own).expect("its threads");
        assert!(listed.contains(&own), "{listed:?}");
        let read = thread_file(root, own, own, ThreadFile::Stat).expect("its stat");
        assert_eq!(Stat::read(&read).map(|stat| stat.group), Some(group));
        // Its name, as the kernel ends it, with a newline.
        let name = thread_file(root, own, own, ThreadFile::Comm).expect("its name");
        assert!(name.len() > 1 && name.ends_with('\n'), "{name:?}");
        // The calling thread is one of them, and the process's own `stat`
        // names its group as its threads' do.
        let calling = calling_thread(root).expect("this thread");
        assert!(threads(root, own).expect("its threads").contains(&calling));
        let whole = process_stat(root, own).expect("its stat");
        assert_eq!(Stat::read(&whole).map(|stat| stat.group), Some(group));
    }
}

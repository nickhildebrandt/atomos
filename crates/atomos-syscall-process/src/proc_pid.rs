// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What the kernel says under `/proc` of a process group's processes and
//! their threads (`proc_pid(5)`): the processes of a group, the threads of a
//! process, and a thread's files -- its name (`comm`), its `stat`, where it
//! waits (`wchan`), the system call it is in (`syscall`) and its kernel
//! stack (`stack`), and a process's bytes of storage (`io`) -- each as the
//! kernel wrote it, read where `/proc` lets
//! the caller's own user read it and the kernel's answer said where not.
//! The CI's test runner reads them of a program its deadline cut, before
//! the first signal (roadmap M0.465); the build's watchdog reads whether
//! the bytes of its sandbox's programs still move (decision 0051, amended
//! 2026-12-29).
//!
//! Every reader takes the process tree's root, `/proc` on a machine and a
//! directory a test lays out as one. A process that ends while it is read
//! leaves its files unreadable, and is no failure of the others: a list
//! passes over an entry it can no longer read, and a file read says the
//! kernel's answer. No command line is read here: reading it takes the
//! process's memory map lock, which a process stuck in the kernel may hold.

use std::io;
use std::path::{Path, PathBuf};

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
        }
    }
}

/// What a `stat` line says of its process or thread that a reader here
/// needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    /// Its state, the kernel's letter for it (`R`, `S`, `D`, ...).
    pub state: String,
    /// Its process group's ID.
    pub group: u32,
}

impl Stat {
    /// The state and the process group a `stat` line says: the first and
    /// third fields after its name, which is in parentheses and may hold
    /// any character -- so the fields are counted from the *last* `)`, as
    /// procps reads them. None where the line holds no such fields.
    #[must_use]
    pub fn read(written: &str) -> Option<Self> {
        let (_, after) = written.rsplit_once(')')?;
        let mut fields = after.split_whitespace();
        let state = fields.next()?.to_owned();
        let group = fields.nth(1)?.parse().ok()?;
        Some(Self { state, group })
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

/// What a process's `io` (`proc_pid_io(5)`) says of its storage: the
/// bytes it caused to be fetched from storage and sent to it -- a read
/// counted as it is asked of the device, a write as its page is dirtied --
/// its own, its threads' that ended, and every child's it reaped, which the
/// kernel adds to the reaper's as it reaps it (`wait_task_zombie`, as
/// measurement 0530 read it). ptrace's read access is needed: a process of
/// the caller's own user, or of a user namespace the caller owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Storage {
    /// The bytes fetched from storage for it (`read_bytes`).
    pub read: u64,
    /// The bytes it sent to storage (`write_bytes`).
    pub written: u64,
}

impl Storage {
    /// The storage a process's `io` says: its `read_bytes:` and
    /// `write_bytes:` lines, each one count. None where either is missing,
    /// given twice, or no count.
    #[must_use]
    pub fn read(written: &str) -> Option<Self> {
        let count = |key: &str| {
            let mut found = written
                .lines()
                .filter_map(|line| line.strip_prefix(key))
                .map(|value| value.trim().parse::<u64>().ok());
            let first = found.next()??;
            found.next().is_none().then_some(first)
        };
        Some(Self {
            read: count("read_bytes:")?,
            written: count("write_bytes:")?,
        })
    }

    /// The two together: the bytes that moved between it and storage.
    #[must_use]
    pub const fn moved(self) -> u64 {
        self.read.saturating_add(self.written)
    }
}

/// The storage of the process `pid` under `root` ([`Storage::read`] of its
/// `io`): none where the file says no such counts.
///
/// # Errors
///
/// What the kernel answered: the process ended, or `/proc` refuses the
/// caller ptrace's read access to it.
pub fn storage(root: &Path, pid: u32) -> Result<Option<Storage>, io::Error> {
    std::fs::read_to_string(root.join(pid.to_string()).join("io"))
        .map(|written| Storage::read(&written))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Stat, Storage, ThreadFile, of_group, storage, thread_file, threads};

    /// Verifies: REQ-SYSCALL-115. Technique: partition. Oracle:
    /// specification (`proc_pid_io(5)`: the lines a reader takes, among
    /// those it passes over; one missing, given twice, or no count).
    #[test]
    fn a_process_s_storage_is_read_from_its_read_and_write_bytes() {
        let written = "rchar: 2012\nwchar: 1314\nsyscr: 7\nsyscw: 3\nread_bytes: 4096\n\
            write_bytes: 268435456\ncancelled_write_bytes: 0\n";
        let read = Storage::read(written).expect("read");
        assert_eq!(
            read,
            Storage {
                read: 4096,
                written: 268_435_456
            }
        );
        assert_eq!(read.moved(), 268_439_552);
        for refused in [
            "read_bytes: 1\n",
            "write_bytes: 1\n",
            "read_bytes: 1\nwrite_bytes: x\n",
            "read_bytes: -1\nwrite_bytes: 1\n",
            "read_bytes: 1\nread_bytes: 2\nwrite_bytes: 1\n",
            "",
        ] {
            assert_eq!(Storage::read(refused), None, "{refused:?}");
        }
        let most = Storage {
            read: u64::MAX,
            written: 1,
        };
        assert_eq!(most.moved(), u64::MAX, "never past the most a count holds");
    }

    /// Verifies: REQ-SYSCALL-115. Technique: scenario. Oracle: observation
    /// (`proc_pid_io(5)` of the kernel's own tree): this process's storage
    /// is read; a process that is not there answers the kernel's word.
    #[test]
    fn the_kernel_s_tree_says_this_process_s_storage() {
        let root = Path::new("/proc");
        assert!(
            storage(root, std::process::id())
                .expect("its own")
                .is_some()
        );
        let laid = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir(laid.path().join("7")).expect("a process's directory");
        std::fs::write(laid.path().join("7").join("io"), "rchar: 1\n").expect("its io");
        assert_eq!(storage(laid.path(), 7).expect("read"), None);
        assert_eq!(
            storage(laid.path(), 8).expect_err("no such process").kind(),
            std::io::ErrorKind::NotFound
        );
    }

    /// Verifies: REQ-CI-612. Technique: syntax. Oracle: specification.
    /// `proc_pid_stat(5)`: a name with spaces and parentheses, the fields
    /// after it, a line without them, a group that is no number.
    #[test]
    fn a_stat_line_is_read_from_its_name_s_last_parenthesis() {
        assert_eq!(
            Stat::read("102 (a (b) c) D 100 77 100 0 -1\n"),
            Some(Stat {
                state: "D".to_owned(),
                group: 77
            })
        );
        assert_eq!(
            Stat::read("7 (x) S 1 7 7\n").map(|stat| stat.group),
            Some(7)
        );
        assert_eq!(Stat::read("7 (x)\n"), None);
        assert_eq!(Stat::read("7 (x) S 1\n"), None);
        assert_eq!(Stat::read("7 (x) S 1 seven 7\n"), None);
        assert_eq!(Stat::read("no name at all"), None);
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
            (12, "12 (sh) S 1 12 12\n"),
            (3, "3 (a (b)) R 12 12 12\n"),
            (40, "40 (other) S 1 40 40\n"),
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
    }
}

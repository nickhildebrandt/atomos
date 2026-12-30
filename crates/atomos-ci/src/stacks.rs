// SPDX-License-Identifier: Apache-2.0

//! What a test program's processes were doing when its deadline cut it
//! (roadmap M0.465; the coordinator, 2026-12-26): for every process of its
//! group and every thread of each, as the kernel says them under `/proc`
//! ([`atomos_syscall_process::proc_pid`]), its name (`comm`), its state
//! (`stat`), where it waits (`wchan`), the system call it is in
//! (`syscall`: its number and arguments, `running`, or `-1` outside one)
//! and its kernel stack (`stack`) where `/proc` lets the runner's own user
//! read it; and the last [`LAST_LINES`] lines the program had said. The
//! test runner ([`crate::programs`]) reads it before it sends the first
//! signal, and keeps it in the step's log after the program's output:
//! before, a hang left only what its tests had said (train A's coverage
//! hang of 2026-12-26 left argument lists alone).
//!
//! **Bounded, never failing.** The reading runs in a thread of its own,
//! which is waited for until the kernel has held it [`BOUND`] -- neither
//! on a processor nor waiting for one, as its own account under `/proc`
//! says: a process stuck in the kernel can hold a lock that reading some
//! of its files waits for, and a record must not hang where the program
//! it records did. A reader a loaded machine keeps waiting for a processor
//! is no such reader: its record is read whole, however long the walk of
//! `/proc` takes (before, the bound was the wall clock's, and cut the
//! record of a test's own group at a load of 200 and more with nothing of
//! it read). What it had read by its bound is said, and that it was cut.
//! A file that cannot be read -- the process ended meanwhile, or `/proc`
//! refuses it -- is said with why, and never fails the record. A thread names itself (`PR_SET_NAME`), and a program
//! writes what it likes: a name's control characters are said escaped,
//! and each line the program said is said after `  > `, so that nothing
//! of theirs makes a line of the step's log that its reader
//! ([`crate::verdict`]) takes for a result.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::os::unix::fs::FileExt as _;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_syscall_process::proc_pid::{self, Stat, ThreadFile};
use atomos_syscall_process::process::Pid;

use crate::deadline::Deadline;

/// How long the reader of the processes may be held in the kernel, neither
/// on a processor nor waiting for one: a hang is ended the moment its
/// record is read, and the record waits for no lock of a process.
pub const BOUND: Duration = Duration::from_secs(2);

/// How many of the last lines the program said the record keeps.
pub const LAST_LINES: usize = 20;

/// How much of the end of the program's log those lines are looked for
/// in: a log is read to its end, never whole.
const TAIL: u64 = 64 * 1024;

/// The record of a program whose deadline `deadline` cut it, its group
/// `group` (none where it has no ID) and its output in `log`: what each
/// of its processes and threads was doing, read within [`BOUND`], and the
/// last [`LAST_LINES`] lines it had said, each line of it ended.
#[must_use]
pub fn record(group: Option<Pid>, deadline: &Deadline, log: &Path) -> String {
    let mut record = format!(
        "== what it was doing when its deadline of {deadline} cut it, each process and thread \
         of its group:\n"
    );
    match group {
        Some(group) => {
            let group = group.as_raw_nonzero().get().cast_unsigned();
            record.push_str(&recorded(reader(), BOUND, move |said| {
                read(Path::new("/proc"), group, said);
            }));
        }
        None => record.push_str("its group is not known: it was started with no ID\n"),
    }
    record.push_str(&last_lines(log));
    record
}

/// The last [`LAST_LINES`] lines of `log`, read from its last [`TAIL`]
/// bytes, each after `  > `, under a line that says how many; where it
/// cannot be read, why.
fn last_lines(log: &Path) -> String {
    let tail = || -> Result<String, std::io::Error> {
        let mut file = std::fs::File::open(log)?;
        let length = file.metadata()?.len();
        file.seek(SeekFrom::Start(length.saturating_sub(TAIL)))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    };
    match tail() {
        Ok(text) => {
            let lines: Vec<&str> = text.lines().collect();
            let last = &lines[lines.len().saturating_sub(LAST_LINES)..];
            let mut said = format!("== the last {} line(s) it had said then:\n", last.len());
            for line in last {
                let _ = writeln!(said, "  > {line}");
            }
            said
        }
        Err(error) => format!(
            "== the last lines it had said could not be read: {}\n",
            atomos_error::said(&error)
        ),
    }
}

/// The thread the processes are read in, named for what it does.
fn reader() -> std::thread::Builder {
    std::thread::Builder::new().name("stacks".to_owned())
}

/// The state of the thread that opens it, as the kernel says it
/// (`proc_pid_stat(5)`).
const STATE: &str = "/proc/thread-self/stat";

/// The time the thread that opens it ran on a processor and waited for
/// one, as the kernel counts it: the first two numbers of its line, in
/// nanoseconds (`proc_pid_schedstat(5)`).
const SCHEDULED: &str = "/proc/thread-self/schedstat";

/// What the reader says: first its account, then the record's lines.
enum Said {
    /// Its own account, which its first act opens: none where the kernel
    /// keeps none.
    Account(Option<Account>),
    /// A line of the record.
    Line(String),
}

/// The kernel's account of the reader's thread, its [`STATE`] and its
/// [`SCHEDULED`], opened by the reader and read by the record.
struct Account {
    /// Its [`STATE`].
    state: File,
    /// Its [`SCHEDULED`].
    scheduled: File,
}

impl Account {
    /// The account of the thread that calls it: none where the kernel
    /// keeps none.
    fn own() -> Option<Self> {
        Some(Self {
            state: File::open(STATE).ok()?,
            scheduled: File::open(SCHEDULED).ok()?,
        })
    }

    /// What [`held`] says of the thread now: none where it has ended and
    /// nothing of it can be read. Its state is read first, so that a
    /// thread said held was so as its time was read, but for a wait begun
    /// between the two reads.
    fn held(&self) -> Option<Duration> {
        let state = read_at_start(&self.state)?;
        let scheduled = read_at_start(&self.scheduled)?;
        held(&state, &scheduled)
    }
}

/// A file of `/proc` read from its start, as it is now; none where it
/// cannot be read.
fn read_at_start(file: &File) -> Option<String> {
    let mut bytes = [0_u8; 1024];
    let length = file.read_at(&mut bytes, 0).ok()?;
    Some(String::from_utf8_lossy(&bytes[..length]).into_owned())
}

/// The time a [`SCHEDULED`] line says its thread ran on a processor and
/// waited for one, in all, as the one reader of the line reads it
/// ([`proc_pid::Scheduled`]): none where the line holds no such numbers.
fn scheduled(line: &str) -> Option<Duration> {
    let scheduled = proc_pid::Scheduled::read(line)?;
    Some(scheduled.ran.saturating_add(scheduled.waited))
}

/// Of a thread whose [`STATE`] says `state` and whose [`SCHEDULED`] says
/// `scheduled`: where it is held -- in the kernel, neither on a processor
/// nor waiting for one -- the time it ran and waited to run, in all, every
/// wait of a held thread counted, since it ran after each; none where it
/// is on a processor or waiting for one (`R`), whose wait is not counted
/// until it runs, or where either line holds no such fields.
fn held(state: &str, scheduled: &str) -> Option<Duration> {
    if Stat::read(state)?.state == "R" {
        return None;
    }
    self::scheduled(scheduled)
}

/// How long the reader has been held, from the moment its account was
/// heard: the time since, less what it spent on a processor or waiting
/// for one meanwhile, as the kernel counts it -- so that a reader a loaded
/// machine keeps waiting is not counted held, one a lock holds is. Without
/// an account, the time since.
struct Held {
    /// The reader's account: none where the kernel keeps none.
    account: Option<Account>,
    /// When its account was heard.
    since: Instant,
    /// What it had spent on a processor or waiting for one by then.
    scheduled: Duration,
}

impl Held {
    /// The count of the reader whose account `account` is, from now.
    fn from(account: Option<Account>) -> Self {
        let scheduled = account
            .as_ref()
            .and_then(|account| scheduled(&read_at_start(&account.scheduled)?))
            .unwrap_or_default();
        Self {
            account,
            since: Instant::now(),
            scheduled,
        }
    }

    /// How long the reader has been held so far: none while it is on a
    /// processor or waiting for one, or once it has ended.
    fn so_far(&self) -> Option<Duration> {
        let scheduled = match &self.account {
            Some(account) => account.held()?.saturating_sub(self.scheduled),
            None => Duration::ZERO,
        };
        Some(self.since.elapsed().saturating_sub(scheduled))
    }
}

/// How long the record waits for its reader next, held `so_far` of its
/// `bound`: the rest of the bound; the whole bound again where it is not
/// held, on a processor or waiting for one, or has ended; none where the
/// bound is reached, and the record is cut.
fn left(bound: Duration, so_far: Option<Duration>) -> Option<Duration> {
    match so_far {
        Some(so_far) => bound.checked_sub(so_far).filter(|left| !left.is_zero()),
        None => Some(bound),
    }
}

/// The lines `reading` says, a line each call, read in a thread `threads`
/// makes and gathered until that thread has been held for `bound` -- in
/// the kernel, neither on a processor nor waiting for one ([`Held`]): where
/// it has not ended by then, the lines it said, and that the record was
/// cut there; where no thread could be made, that the processes could not
/// be read, and why. A reader a loaded machine keeps waiting is waited
/// for, one a lock holds is not.
fn recorded(
    threads: std::thread::Builder,
    bound: Duration,
    reading: impl FnOnce(&dyn Fn(String)) + Send + 'static,
) -> String {
    let (said, heard) = mpsc::channel::<Said>();
    // Never joined: a reader the kernel holds in a read ends when it lets
    // go, and the record does not wait for it. Its first act opens its
    // account, which reads nothing of another process and waits for none.
    let started = threads.spawn(move || {
        drop(said.send(Said::Account(Account::own())));
        reading(&|line| drop(said.send(Said::Line(line))));
    });
    if let Err(error) = started {
        return format!(
            "the processes could not be read: no thread to read them in: {}\n",
            atomos_error::said(&error)
        );
    }
    let mut record = String::new();
    let mut held: Option<Held> = None;
    loop {
        let wait = held.as_ref().map(|held| left(bound, held.so_far()));
        let next = match wait {
            // Until its account is heard, the reader has read nothing.
            None => heard
                .recv()
                .map_err(|_| mpsc::RecvTimeoutError::Disconnected),
            // Past its bound, what it said by then is taken, and where it
            // has ended meanwhile, the record is whole.
            Some(wait) => heard.recv_timeout(wait.unwrap_or_default()),
        };
        let cut = match next {
            Ok(Said::Account(account)) => {
                held = Some(Held::from(account));
                false
            }
            Ok(Said::Line(line)) => {
                record.push_str(&line);
                record.push('\n');
                false
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return record,
            Err(mpsc::RecvTimeoutError::Timeout) => wait == Some(None),
        };
        if cut {
            let _ = writeln!(
                record,
                "the record was cut at its bound of {}: what it had not read by then is missing",
                atomos_output::duration(bound)
            );
            return record;
        }
    }
}

/// Says, a line each, every process of the group `group` under `root` --
/// in the order of their IDs -- and each of its threads.
fn read(root: &Path, group: u32, said: &dyn Fn(String)) {
    let members = match proc_pid::of_group(root, group) {
        Ok(members) => members,
        Err(error) => {
            said(format!(
                "{} could not be read: {}",
                root.display(),
                atomos_error::said(&error)
            ));
            return;
        }
    };
    if members.is_empty() {
        said(format!("no process of group {group} is left"));
    }
    for pid in members {
        said(format!("process {pid}"));
        match proc_pid::threads(root, pid) {
            Ok(threads) => {
                for thread in threads {
                    thread_said(root, pid, thread, said);
                }
            }
            Err(error) => said(format!(
                "  its threads could not be read: {}",
                atomos_error::said(&error)
            )),
        }
    }
}

/// Says the thread `thread` of the process `pid` under `root`: a line of
/// its name, state, wait channel and system call, then its kernel stack.
fn thread_said(root: &Path, pid: u32, thread: u32, said: &dyn Fn(String)) {
    let file = |file: ThreadFile| {
        proc_pid::thread_file(root, pid, thread, file)
            .map_err(|error| format!("{} unreadable: {}", file.word(), atomos_error::said(&error)))
    };
    // A thread names itself: its control characters are said escaped, so
    // that no name makes a line of a log of its own.
    let name = file(ThreadFile::Comm).map_or_else(
        |why| why,
        |name| name.trim_end_matches('\n').escape_debug().to_string(),
    );
    let state = file(ThreadFile::Stat).map_or_else(
        |why| why,
        |stat| Stat::read(&stat).map_or_else(|| "no state".to_owned(), |stat| stat.state),
    );
    let waits = file(ThreadFile::Wchan).map_or_else(
        |why| why,
        |wchan| match wchan.trim() {
            "" | "0" => "waiting in nothing".to_owned(),
            channel => format!("waiting in {channel}"),
        },
    );
    let call = file(ThreadFile::Syscall)
        .map_or_else(|why| why, |call| format!("system call {}", call.trim()));
    said(format!(
        "  thread {thread} ({name}): state {state}, {waits}, {call}"
    ));
    match file(ThreadFile::Stack) {
        Ok(stack) => {
            for frame in stack.lines() {
                said(format!("    {frame}"));
            }
        }
        Err(why) => said(format!("    {why}")),
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::path::Path;
    use std::sync::mpsc;
    use std::time::Duration;

    use atomos_syscall_process::proc_pid::Stat;
    use atomos_syscall_process::process::Pid;

    use super::{
        BOUND, Held, LAST_LINES, TAIL, held, last_lines, left, read, reader, record, recorded,
        scheduled,
    };
    use crate::deadline::{Basis, Deadline};

    /// The lines [`read`] says of `group` under `root`, gathered.
    fn of_group(root: &Path, group: u32) -> String {
        let root = root.to_path_buf();
        recorded(reader(), BOUND, move |said| read(&root, group, said))
    }

    /// Lays a thread's files under `root/<pid>/task/<tid>`, each of `files`
    /// a name and its text, and the process's own `stat`.
    fn lay(root: &Path, pid: u32, tid: u32, files: &[(&str, &str)]) {
        let thread = root
            .join(pid.to_string())
            .join("task")
            .join(tid.to_string());
        std::fs::create_dir_all(&thread).expect("a thread's directory");
        for (name, text) in files {
            std::fs::write(thread.join(name), text).expect("a thread's file");
        }
        if let Some((_, stat)) = files.iter().find(|(name, _)| *name == "stat") {
            std::fs::write(root.join(pid.to_string()).join("stat"), stat)
                .expect("a process's stat");
        }
    }

    /// Verifies: REQ-CI-612. Technique: partition. Oracle: specification.
    /// For each process of a cut program's group and each thread: its
    /// name, state, wait channel, system call and kernel stack, an
    /// unreadable file said and never a failure -- a member with every
    /// file, one whose stack and system call are refused, a thread whose
    /// name holds parentheses and a line of a log's, another group's
    /// process, an entry that is no process, a process gone since it was
    /// listed; worked by hand from proc(5)'s file forms.
    #[test]
    fn each_thread_of_each_process_of_the_group_is_said_and_no_other() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        lay(
            root,
            100,
            100,
            &[
                ("comm", "sh\n"),
                ("stat", "100 (sh) S 1 100 100 0 -1 4194560\n"),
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
            root,
            101,
            101,
            &[
                ("comm", "sleep\n"),
                ("stat", "101 (sleep) S 100 100 100 0 -1 4194560\n"),
                ("wchan", "hrtimer_nanosleep"),
            ],
        );
        lay(
            root,
            101,
            102,
            &[
                ("comm", "a (b)\nFAILED: c\n"),
                ("stat", "102 (a (b) c) D 100 100 100 0 -1 4194560\n"),
                ("wchan", "0"),
                ("syscall", "running\n"),
                ("stack", ""),
            ],
        );
        lay(
            root,
            200,
            200,
            &[
                ("comm", "other\n"),
                ("stat", "200 (other) R 1 200 200 0 -1 4194560\n"),
            ],
        );
        std::fs::create_dir_all(root.join("self")).expect("an entry of no process");
        std::fs::create_dir_all(root.join("300")).expect("a process gone since");
        assert_eq!(
            of_group(root, 100),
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

    /// Verifies: REQ-CI-612. Technique: partition. Oracle: specification.
    /// An unreadable record is said, never a failure: no member left, a
    /// tree that cannot be read, a process whose threads cannot be read, a
    /// thread with no files, a `stat` without fields.
    #[test]
    fn what_cannot_be_read_is_said() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        assert_eq!(of_group(root, 7), "no process of group 7 is left\n");
        let missing = root.join("missing");
        let said = of_group(&missing, 7);
        assert!(
            said.starts_with(&format!("{} could not be read: ", missing.display())),
            "{said}"
        );
        std::fs::create_dir_all(root.join("7")).expect("a process");
        std::fs::write(root.join("7").join("stat"), "7 (x) S 1 7 7 0 -1 64\n").expect("its stat");
        let said = of_group(root, 7);
        assert!(
            said.starts_with("process 7\n  its threads could not be read: "),
            "{said}"
        );
        std::fs::create_dir_all(root.join("7").join("task").join("7")).expect("a thread");
        assert_eq!(
            of_group(root, 7),
            "process 7\n\
             \x20 thread 7 (comm unreadable: No such file or directory (os error 2)): state stat \
             unreadable: No such file or directory (os error 2), wchan unreadable: No such file \
             or directory (os error 2), syscall unreadable: No such file or directory (os error \
             2)\n\
             \x20   stack unreadable: No such file or directory (os error 2)\n"
        );
        std::fs::write(
            root.join("7").join("task").join("7").join("stat"),
            "7 (x)\n",
        )
        .expect("a stat of no fields");
        let said = of_group(root, 7);
        assert!(said.contains("state no state"), "{said}");
    }

    /// Verifies: REQ-CI-612. Technique: boundary. Oracle: specification.
    /// The record is bounded: a reader the kernel has held for its bound
    /// -- of nothing, the reader waiting for good, so that nothing it says
    /// races the bound -- is no longer waited for, and the record says it
    /// was cut.
    #[test]
    fn a_reader_past_its_bound_is_cut() {
        let (_held, waits) = mpsc::channel::<()>();
        let said = recorded(reader(), Duration::ZERO, move |_| {
            // Waits until the test has ended: never within the bound.
            let _ = waits.recv();
        });
        assert_eq!(
            said,
            "the record was cut at its bound of 0.0\u{a0}s: what it had not read by then is missing\n"
        );
    }

    /// Verifies: REQ-CI-612. Technique: boundary. Oracle: specification.
    /// A reader on a processor or waiting for one is not held: one that
    /// works twice the record's bound on the wall's clock is waited for,
    /// and its record is whole -- as a walk of `/proc` on a loaded machine
    /// is, which the wall's clock cut at a load of 200 (the flakes stage's
    /// round of 2026-12-28 at load 347, and 3813 of 5120 copies of
    /// `the_record_reads_the_kernel_s_tree_and_the_program_s_log` on
    /// atomos-build12 at loads of 200 to 413).
    #[test]
    fn a_reader_on_a_processor_past_its_bound_is_waited_for() {
        let said = recorded(reader(), BOUND, move |said| {
            // Works, never waits, for two bounds of the wall's clock.
            let began = std::time::Instant::now();
            while began.elapsed() < 2 * BOUND {
                std::hint::spin_loop();
            }
            said("read whole".to_owned());
        });
        assert_eq!(said, "read whole\n");
    }

    /// Verifies: REQ-CI-612. Technique: partition. Oracle: specification
    /// (`proc_pid_stat(5)`, and the kernel's line of a thread's time,
    /// [`super::SCHEDULED`]). A thread is held
    /// where its state is any but `R`, and then its time on a processor
    /// and waiting for one is the sum of its line's first two numbers;
    /// lines without those fields say nothing.
    #[test]
    fn a_thread_is_held_where_it_is_neither_on_a_processor_nor_waiting_for_one() {
        // Its time on a processor and waiting for one, in nanoseconds, as
        // its line says them.
        let (ran, waited): (u64, u64) = (5, 7);
        let time = format!("{ran} {waited} 1\n");
        assert_eq!(
            held("7 (x) S 1 7 7 0 -1 64\n", &time),
            Some(Duration::from_nanos(ran + waited))
        );
        assert_eq!(
            held("7 (x) D 1 7 7 0 -1 64\n", &time),
            Some(Duration::from_nanos(ran + waited))
        );
        assert_eq!(held("7 (x) R 1 7 7 0 -1 64\n", &time), None);
        assert_eq!(held("7 (x)\n", &time), None);
        assert_eq!(held("7 (x) S 1 7 7 0 -1 64\n", ""), None);
        assert_eq!(scheduled("5"), None);
        assert_eq!(scheduled("x 7"), None);
        assert_eq!(scheduled("5 x"), None);
        assert_eq!(
            scheduled(&format!("{} 1 1", u64::MAX)).map(|time| time.as_nanos()),
            Some(u128::from(u64::MAX) + 1)
        );
    }

    /// Verifies: REQ-CI-612. Technique: boundary. Oracle: specification.
    /// The record waits for the rest of its bound where its reader is
    /// held, the whole bound again where it is not, and no more at the
    /// bound and past it; without an account of the reader, every moment
    /// since it was heard counts held.
    #[test]
    fn the_record_waits_the_rest_of_its_bound_and_none_past_it() {
        let quarter = BOUND / 4;
        assert_eq!(left(BOUND, None), Some(BOUND));
        assert_eq!(left(BOUND, Some(quarter)), Some(3 * quarter));
        assert_eq!(left(BOUND, Some(BOUND)), None);
        assert_eq!(left(BOUND, Some(3 * BOUND)), None);
        let unaccounted = Held::from(None);
        let so_far = unaccounted.so_far().expect("counted");
        assert!(so_far <= unaccounted.since.elapsed(), "{so_far:?}");
    }

    /// Verifies: REQ-CI-612. Technique: error guessing. Oracle:
    /// specification -- a record is said whatever fails. No thread can be
    /// made to read in -- one whose stack of a pebibyte no address space
    /// of today's machines maps (2^47 bytes are a process's): the record
    /// says the processes could not be read and why, and reads nothing.
    #[test]
    fn where_no_thread_can_read_the_processes_the_record_says_so() {
        let unmappable = std::thread::Builder::new().stack_size(1 << 50);
        let said = recorded(unmappable, Duration::ZERO, |_| {});
        assert!(
            said.starts_with("the processes could not be read: no thread to read them in: "),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-612. Technique: boundary. Oracle: specification.
    /// The last lines: none, fewer than kept, more than kept, a log longer
    /// than the tail read, a line that would read as a result, a log that
    /// is not there.
    #[test]
    fn the_last_lines_it_said_are_kept_each_after_a_mark() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = directory.path().join("log");
        std::fs::write(&log, "").expect("an empty log");
        assert_eq!(
            last_lines(&log),
            "== the last 0 line(s) it had said then:\n"
        );
        std::fs::write(&log, "     Running sh\nFAILED: x\n").expect("a log");
        assert_eq!(
            last_lines(&log),
            "== the last 2 line(s) it had said then:\n  >      Running sh\n  > FAILED: x\n"
        );
        let many = (0..LAST_LINES + 5).fold(String::new(), |mut many, line| {
            let _ = writeln!(many, "{line}");
            many
        });
        std::fs::write(&log, many).expect("a long log");
        let said = last_lines(&log);
        assert!(
            said.starts_with(&format!(
                "== the last {LAST_LINES} line(s) it had said then:\n  > 5\n"
            )),
            "{said}"
        );
        assert!(
            said.ends_with(&format!("  > {}\n", LAST_LINES + 4)),
            "{said}"
        );
        // A log past the tail: its first line is never read.
        let mut past = "first\n".to_owned();
        past.push_str(&"x".repeat(usize::try_from(TAIL).expect("a size")));
        past.push_str("\nlast\n");
        std::fs::write(&log, past).expect("a longer log");
        let said = last_lines(&log);
        assert!(!said.contains("first"), "{said}");
        assert!(said.ends_with("  > last\n"), "{said}");
        let said = last_lines(&directory.path().join("missing"));
        assert!(
            said.starts_with("== the last lines it had said could not be read: "),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-612. Technique: scenario. Oracle: observation.
    /// The record of this test's own group from the kernel's tree: its
    /// deadline named, this process and a thread with its state said, and
    /// its log's last lines; and one of a program with no ID.
    #[test]
    fn the_record_reads_the_kernel_s_tree_and_the_program_s_log() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = directory.path().join("log");
        std::fs::write(&log, "     Running sleep\n").expect("a log");
        let stat = std::fs::read_to_string("/proc/self/stat").expect("its own stat");
        let group = Stat::read(&stat).expect("its own fields").group;
        let deadline = Deadline {
            within: Duration::from_secs(300),
            basis: Basis::Floor,
        };
        let said = record(Pid::from_raw(group.cast_signed()), &deadline, &log);
        assert!(
            said.starts_with(
                "== what it was doing when its deadline of 5\u{a0}min (the least it is given) cut \
                 it, each process and thread of its group:\n"
            ),
            "{said}"
        );
        assert!(
            said.contains(&format!("process {}\n", std::process::id())),
            "{said}"
        );
        assert!(
            said.contains("  thread ") && said.contains(": state "),
            "{said}"
        );
        assert!(
            said.ends_with("== the last 1 line(s) it had said then:\n  >      Running sleep\n"),
            "{said}"
        );
        assert_eq!(
            record(None, &deadline, &log),
            "== what it was doing when its deadline of 5\u{a0}min (the least it is given) cut \
             it, each process and thread of its group:\n\
             its group is not known: it was started with no ID\n\
             == the last 1 line(s) it had said then:\n  >      Running sleep\n"
        );
    }
}

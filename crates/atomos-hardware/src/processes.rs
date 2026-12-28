// SPDX-License-Identifier: Apache-2.0

//! The machine's threads counted by what they do -- running, sleeping,
//! waiting in the kernel for a device (`D`) -- and by the control group
//! they are in, the kernel's own threads apart: one walk of
//! `/proc/<pid>/stat` and `/proc/<pid>/task/<tid>/stat` (proc(5)), which
//! anyone may read of every process (roadmap M7.93). It answers "who waits": 230 threads in `D` at
//! 10 % busy is a machine that waits rather than computes, and the groups
//! they are in say whose they are (whyslow, §1).
//!
//! **Each `D` thread by name.** A thread waiting in the kernel is said with
//! its process, the process's start -- which tells a process from a later
//! one of the same ID -- and its command, so that a cause can be matched to
//! an onset; where it waits (its wait channel) is another account's to
//! read only with ptrace's right, and not read here (roadmap M7.94).
//!
//! **The kernel's threads told apart by one read.** Each entry of the
//! processes' list is read once, its `stat` -- the process's leader's: its
//! state, its flags, whose `PF_KTHREAD` says one of the kernel's own, its
//! start, its command and how many threads it has. A kernel thread is a
//! process of one thread, so that read is the whole of it; a process of
//! one thread needs no listing of its threads either, and one of more has
//! each other thread's `stat` read from its `task` directory.
//!
//! **A process's group is read once.** `/proc/<pid>/cgroup` is read the
//! first time a process is met and kept by its ID and its start, so that a
//! walk reads one file a thread and one a new process. A process systemd
//! moves after its start is counted in its first group until it ends: the
//! service manager moves a process into its unit as it starts it.
//!
//! **Bounded twice.** A walk reads at most [`MOST`] threads of processes --
//! the kernel's own threads, some 9,600 on a server of 64 processors, do
//! not count to it, so that they never keep the processes unseen -- and at
//! most [`MOST_LISTED`] entries of the processes' list, kernel threads and
//! processes alike, each one read of its `stat`. It goes by ascending ID,
//! so a cut walk leaves out the processes of the highest IDs -- mostly the
//! newest --, and it says each cut by how much it left out: the threads of
//! processes past [`MOST`], counted from each process's `stat`
//! ([`Tasks::left_out`]), and the entries past [`MOST_LISTED`], unread and
//! of either kind ([`Tasks::unlisted`]). At some 20 us a read (measurement
//! 0464), the `stat`s alone cost at most some 0.9 s, and a first walk,
//! which also lists the task directories and reads up to [`MOST`]
//! processes' groups, about a second or more. A process or thread that ends
//! during the walk is passed over, and one whose files the reader may not
//! read (`hidepid=noaccess`) is counted as refused ([`Tasks::refused`]); a
//! process `hidepid=invisible` hides is not listed, and so not counted at
//! all.
//!
//! **A command is its bytes.** The kernel writes a thread's command as its
//! process gave it -- any bytes by `prctl(PR_SET_NAME)`, a name `execve`
//! cut at 15 bytes within a character --, so a command that is no UTF-8 is
//! taken with U+FFFD for each such byte, never a walk refused for it.
//!
//! What a walk costs is measurement 0464's: about 20 us a thread on a
//! build VM, 1,100 threads -- some 22 ms -- on an idle laptop; the collector
//! runs it while something waits, never at rest.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use atomos_syscall_process::control_group::listed_group;

use crate::kernel_file::{self, Error, Unlike};

/// The most threads of processes a walk reads.
pub const MOST: usize = 10_000;

/// The most entries of the processes' list a walk reads, one `stat` each:
/// the kernel's threads and the processes, the highest IDs left out.
pub const MOST_LISTED: usize = 32_768;

// The list's bound holds every thread of processes the walk reads, each
// process's leader an entry of it.
const _: () = assert!(MOST_LISTED > MOST);

/// The most a thread's `stat` says: 52 fields of at most 20 digits and a
/// command of at most 64 bytes.
const STAT_BOUND: usize = 4096;

/// The most a process's list of groups says: its line of the unified
/// hierarchy and the v1 lines of a hybrid machine.
const GROUPS_BOUND: usize = 16_384;

/// The kernel's flag of its own threads (`PF_KTHREAD`, include/linux/sched.h).
const KERNEL_THREAD: u64 = 0x0020_0000;

/// What a thread does, by the letter of its `stat` (proc(5), "(3) state").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// Running or runnable (`R`).
    Running,
    /// Sleeping until woken, interruptibly (`S`).
    Sleeping,
    /// Waiting in the kernel, uninterruptibly -- for a device, a lock, a
    /// file system's room (`D`).
    Waiting,
    /// Stopped by a signal (`T`).
    Stopped,
    /// Stopped by its tracer (`t`).
    Traced,
    /// Ended, its parent not yet told (`Z`).
    Zombie,
    /// Ended (`X`).
    Dead,
    /// A kernel thread parked (`P`).
    Parked,
    /// A kernel thread idle: sleeping uninterruptibly without counting to
    /// the load (`I`).
    Idle,
}

impl State {
    /// Every state, in this order.
    pub const ALL: [Self; 9] = [
        Self::Running,
        Self::Sleeping,
        Self::Waiting,
        Self::Stopped,
        Self::Traced,
        Self::Zombie,
        Self::Dead,
        Self::Parked,
        Self::Idle,
    ];

    /// The state the kernel's `letter` says.
    #[must_use]
    pub const fn of_letter(letter: char) -> Option<Self> {
        Some(match letter {
            'R' => Self::Running,
            'S' => Self::Sleeping,
            'D' => Self::Waiting,
            'T' => Self::Stopped,
            't' => Self::Traced,
            'Z' => Self::Zombie,
            'X' => Self::Dead,
            'P' => Self::Parked,
            'I' => Self::Idle,
            _ => return None,
        })
    }

    /// The kernel's letter of it.
    #[must_use]
    pub const fn letter(self) -> char {
        match self {
            Self::Running => 'R',
            Self::Sleeping => 'S',
            Self::Waiting => 'D',
            Self::Stopped => 'T',
            Self::Traced => 't',
            Self::Zombie => 'Z',
            Self::Dead => 'X',
            Self::Parked => 'P',
            Self::Idle => 'I',
        }
    }

    /// Its place in [`State::ALL`].
    const fn index(self) -> usize {
        self as usize
    }
}

/// What a thread's `stat` says that a walk reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    /// Its command: the name the kernel keeps, at most 15 bytes for a
    /// process's own (`comm`).
    pub command: String,
    /// What it does.
    pub state: State,
    /// Whether it is one of the kernel's own (`PF_KTHREAD`).
    pub kernel: bool,
    /// When it started, in clock ticks since the machine started -- a
    /// hundredth of a second on Linux (`USER_HZ`).
    pub started: u64,
    /// How many threads its process has (`num_threads`).
    pub threads: u64,
}

/// What a thread's `stat` `text` says ([`Stat`]): its command between the
/// first `(` and the last `)` -- a command may hold both --, then its
/// fields, the state the first, the flags the seventh, the count of its
/// process's threads the eighteenth, the start the twentieth.
///
/// # Errors
///
/// What is not that form, said.
pub fn stat(text: &str) -> Result<Stat, Unlike> {
    let line = text.strip_suffix('\n').unwrap_or(text);
    let (Some(open), Some(close)) = (line.find(" ("), line.rfind(')')) else {
        return Err("it has no command in parentheses".into());
    };
    if close < open + 2 || !line[..open].bytes().all(|byte| byte.is_ascii_digit()) || open == 0 {
        return Err("it begins with no ID and command".into());
    }
    let command = line[open + 2..close].to_owned();
    let fields: Vec<&str> = line[close + 1..].split(' ').skip(1).collect();
    if line.as_bytes().get(close + 1) != Some(&b' ') || fields.len() < 20 {
        return Err(format!(
            "it has {} fields after its command, not 20 or more",
            fields.len()
        )
        .into());
    }
    let mut letters = fields[0].chars();
    let state = match (letters.next(), letters.next()) {
        (Some(letter), None) => State::of_letter(letter),
        _ => None,
    }
    .ok_or_else(|| format!("`{}` is no state's letter", fields[0].escape_debug()))?;
    let number = |at: usize, what: &str| {
        kernel_file::count::<u64>(fields[at])
            .ok_or_else(|| format!("its {what} `{}` is no count", fields[at].escape_debug()))
    };
    Ok(Stat {
        command,
        state,
        kernel: number(6, "flags")? & KERNEL_THREAD != 0,
        started: number(19, "start")?,
        threads: number(17, "count of threads")?,
    })
}

/// Threads counted by what they do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts([u32; 9]);

impl Counts {
    /// How many do `state`.
    #[must_use]
    pub const fn of(&self, state: State) -> u32 {
        self.0[state.index()]
    }

    /// How many in all.
    #[must_use]
    pub fn total(&self) -> u32 {
        self.0.iter().sum()
    }

    /// One more doing `state`.
    const fn count(&mut self, state: State) {
        self.0[state.index()] = self.0[state.index()].saturating_add(1);
    }
}

/// A thread waiting in the kernel (`D`), by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiter {
    /// Its process's ID.
    pub process: u32,
    /// Its own ID.
    pub thread: u32,
    /// Its process's command.
    pub command: String,
    /// When its process started, in clock ticks since the machine started.
    pub started: u64,
    /// The control group its process is in, from the hierarchy's root
    /// (`/system.slice/foo.service`); empty where it could not be read.
    pub group: String,
}

/// What one walk found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tasks {
    /// The threads of processes, by what they do.
    pub threads: Counts,
    /// The kernel's own threads, by what they do.
    pub kernel: Counts,
    /// The threads of processes by the control group they are in.
    pub groups: BTreeMap<String, Counts>,
    /// Every thread of a process that waits in the kernel.
    pub waiting: Vec<Waiter>,
    /// What the reader may not read: each process whose `stat` or list of
    /// threads was refused, once, and each thread whose `stat` was.
    pub refused: u32,
    /// The threads of processes left unread past [`MOST`], as their
    /// processes' `stat` counted them.
    pub left_out: u64,
    /// The entries of the processes' list left unread past
    /// [`MOST_LISTED`], kernel threads and processes alike.
    pub unlisted: u32,
}

impl Tasks {
    /// Whether either bound cut the walk.
    #[must_use]
    pub const fn cut(&self) -> bool {
        self.left_out > 0 || self.unlisted > 0
    }
}

/// A process's group, as it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Known {
    /// When the process started.
    started: u64,
    /// Its group, or empty.
    group: String,
}

/// The walker: the processes' directory and the groups of the processes it
/// met, kept from one walk to the next.
#[derive(Debug, Clone)]
pub struct Walker {
    /// `/proc`, under the root.
    processes: PathBuf,
    /// Each process's group, by its ID.
    known: HashMap<u32, Known>,
}

impl Walker {
    /// A walker of the processes under `root` (`<root>/proc`).
    #[must_use]
    pub fn new(root: &Path) -> Self {
        Self {
            processes: root.join("proc"),
            known: HashMap::new(),
        }
    }

    /// One walk of every thread, at most [`MOST`] of processes and
    /// [`MOST_LISTED`] entries of the processes' list.
    ///
    /// # Errors
    ///
    /// What listing the processes met, and a `stat` that is not the
    /// kernel's form ([`Error::Malformed`]); a process or thread gone
    /// during the walk is passed over, one refused counted.
    pub fn walk(&mut self) -> Result<Tasks, Error> {
        self.walked(MOST, MOST_LISTED)
    }

    /// One walk of every thread, at most `most` of processes and
    /// `most_listed` entries of the processes' list.
    fn walked(&mut self, most: usize, most_listed: usize) -> Result<Tasks, Error> {
        let mut tasks = Tasks::default();
        let mut read = 0;
        let mut seen = HashSet::new();
        let mut listed = numbered(&self.processes)?;
        listed.sort_unstable();
        for (at, process) in listed.iter().copied().enumerate() {
            if at == most_listed {
                tasks.unlisted = u32::try_from(listed.len() - at).unwrap_or(u32::MAX);
                break;
            }
            let directory = self.processes.join(process.to_string());
            let Some(leader) = passed_over(read_stat(&directory.join("stat")), &mut tasks.refused)?
            else {
                continue;
            };
            if leader.kernel {
                tasks.kernel.count(leader.state);
                continue;
            }
            if read == most {
                tasks.left_out = tasks.left_out.saturating_add(leader.threads);
                continue;
            }
            read += 1;
            seen.insert(process);
            let group = self.group(process, leader.started);
            let mut met = Met {
                tasks: &mut tasks,
                process,
                leader: &leader,
                group: &group,
            };
            met.count(process, leader.state);
            if leader.threads <= 1 {
                continue;
            }
            let listing = directory.join("task");
            let Some(mut others) = passed_over(numbered(&listing), &mut met.tasks.refused)? else {
                continue;
            };
            others.retain(|thread| *thread != process);
            others.sort_unstable();
            for (done, thread) in others.iter().copied().enumerate() {
                if read == most {
                    let left = u64::try_from(others.len() - done).unwrap_or(u64::MAX);
                    met.tasks.left_out = met.tasks.left_out.saturating_add(left);
                    break;
                }
                read += 1;
                let path = listing.join(thread.to_string()).join("stat");
                if let Some(thread_stat) = passed_over(read_stat(&path), &mut met.tasks.refused)? {
                    met.count(thread, thread_stat.state);
                }
            }
        }
        // A process the walk did not meet is forgotten, a cut walk's too:
        // the next walk, cut at the same place, would not meet it either,
        // and a machine always past the bound keeps no more than it reads.
        self.known.retain(|process, _| seen.contains(process));
        Ok(tasks)
    }

    /// The group of `process`, started at `started`: kept, or read.
    fn group(&mut self, process: u32, started: u64) -> String {
        if let Some(known) = self.known.get(&process)
            && known.started == started
        {
            return known.group.clone();
        }
        let path = self.processes.join(process.to_string()).join("cgroup");
        // A group's name is any bytes its creator gave: one that is no
        // UTF-8 said with U+FFFD, never as no group.
        let group = kernel_file::read_bytes(&path, GROUPS_BOUND)
            .ok()
            .and_then(|listed| listed_group(&String::from_utf8_lossy(&listed)).map(str::to_owned))
            .unwrap_or_default();
        self.known.insert(
            process,
            Known {
                started,
                group: group.clone(),
            },
        );
        group
    }
}

/// A process met by a walk: where its threads are counted.
struct Met<'walk> {
    /// What the walk found so far.
    tasks: &'walk mut Tasks,
    /// The process's ID.
    process: u32,
    /// Its leader's `stat`: its start and command, each thread's.
    leader: &'walk Stat,
    /// Its group.
    group: &'walk str,
}

impl Met<'_> {
    /// Its `thread`, doing `state`, counted, and named where it waits.
    fn count(&mut self, thread: u32, state: State) {
        self.tasks.threads.count(state);
        self.tasks
            .groups
            .entry(self.group.to_owned())
            .or_default()
            .count(state);
        if state == State::Waiting {
            self.tasks.waiting.push(Waiter {
                process: self.process,
                thread,
                command: self.leader.command.clone(),
                started: self.leader.started,
                group: self.group.to_owned(),
            });
        }
    }
}

/// The `stat` at `path`, read: its command the bytes its process gave, a
/// byte that is no UTF-8 said as U+FFFD.
fn read_stat(path: &Path) -> Result<Stat, Error> {
    let bytes = kernel_file::read_bytes(path, STAT_BOUND)?;
    stat(&String::from_utf8_lossy(&bytes)).map_err(|why| Error::malformed(path, why))
}

/// What a walk does with what reading met: its value; nothing where what
/// was read is gone, or the reader was refused it -- counted in
/// `refused` --, so that the walk goes on; or the error that ends it.
fn passed_over<T>(read: Result<T, Error>, refused: &mut u32) -> Result<Option<T>, Error> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.is_gone() => Ok(None),
        Err(Error::Refused { .. }) => {
            *refused = refused.saturating_add(1);
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// The entries of `directory` named by a number, in no order.
fn numbered(directory: &Path) -> Result<Vec<u32>, Error> {
    let entries = std::fs::read_dir(directory).map_err(|source| Error::of(directory, source))?;
    let mut numbered = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| Error::of(directory, source))?;
        if let Some(number) = entry.file_name().to_str().and_then(kernel_file::count) {
            numbered.push(number);
        }
    }
    Ok(numbered)
}

#[cfg(test)]
mod tests {
    //! The walk held to stand-in trees laid as proc(5) lays them: states,
    //! kernel threads, groups, processes and threads that vanish, a
    //! refusal, the bound.

    use std::path::Path;

    use proptest::prelude::*;

    use super::{MOST, Stat, State, Walker, passed_over, stat};
    use crate::kernel_file::Error;

    /// A thread's `stat` as Linux 6.12 writes it: `pid`, `command`, `state`,
    /// `flags`, `start` and the count of its process's threads set, every
    /// other field as a sleeping shell's.
    fn counted_line(
        pid: u32,
        command: &str,
        state: char,
        flags: u64,
        start: u64,
        threads: usize,
    ) -> String {
        format!(
            "{pid} ({command}) {state} 1 {pid} {pid} 34816 {pid} {flags} 1056 0 0 0 3 1 0 0 20 0 \
             {threads} 0 {start} 8818688 1236 18446744073709551615 1 1 0 0 0 0 65536 3686404 \
             1266761467 0 0 0 17 2 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
        )
    }

    /// The `stat` of a thread of a process of one thread.
    fn line(pid: u32, command: &str, state: char, flags: u64, start: u64) -> String {
        counted_line(pid, command, state, flags, start, 1)
    }

    /// A process laid under `root`: its threads, each `(tid, state)`, the
    /// first its leader, whose `stat` the process's says; its group's line.
    fn lay(root: &Path, pid: u32, command: &str, threads: &[(u32, char)], flags: u64, group: &str) {
        let process = root.join(format!("proc/{pid}"));
        let start = 4200 + u64::from(pid);
        for (tid, state) in threads {
            let task = process.join(format!("task/{tid}"));
            std::fs::create_dir_all(&task).expect("made");
            let said = counted_line(*tid, command, *state, flags, start, threads.len());
            if *tid == threads[0].0 {
                std::fs::write(process.join("stat"), &said).expect("laid");
            }
            std::fs::write(task.join("stat"), said).expect("laid");
        }
        std::fs::write(process.join("cgroup"), group).expect("laid");
    }

    /// Verifies: REQ-OBSERVE-385, REQ-OBSERVE-383. Technique: partition.
    /// Oracle: specification (proc(5): the command between the first `(`
    /// and the last `)`; state the third field, flags the ninth, start the
    /// twenty-second).
    #[test]
    fn a_thread_s_stat_says_its_command_state_kind_and_start() {
        assert_eq!(
            stat(&line(4242, "cp", 'D', 0x0040_0000, 987_654)),
            Ok(Stat {
                command: "cp".to_owned(),
                state: State::Waiting,
                kernel: false,
                started: 987_654,
                threads: 1,
            })
        );
        assert_eq!(
            stat(&counted_line(4242, "cp", 'S', 0, 1, 37)).map(|read| read.threads),
            Ok(37)
        );
        let kernel = stat(&line(2, "kthreadd", 'S', 0x0020_8040, 0)).expect("read");
        assert!(kernel.kernel);
        // A command may hold spaces and parentheses.
        let odd = stat(&line(7, "a) (b c)", 'R', 0, 1)).expect("read");
        assert_eq!(
            (odd.command.as_str(), odd.state),
            ("a) (b c)", State::Running)
        );
        for state in State::ALL {
            assert_eq!(State::of_letter(state.letter()), Some(state));
        }
        assert_eq!(State::of_letter('W'), None);
    }

    /// Verifies: REQ-OBSERVE-383. Technique: syntax, boundary. Oracle:
    /// specification (what the kernel never writes is refused, said).
    #[test]
    fn a_stat_not_of_the_kernel_s_form_is_refused_with_why() {
        let short = "1 (init) S 0 1 1 0 -1 4194560\n";
        assert_eq!(
            stat(short),
            Err("it has 7 fields after its command, not 20 or more".into())
        );
        assert_eq!(
            stat("1 init S"),
            Err("it has no command in parentheses".into())
        );
        assert_eq!(
            stat("(init) S"),
            Err("it has no command in parentheses".into())
        );
        assert_eq!(
            stat("x (init) S"),
            Err("it begins with no ID and command".into())
        );
        assert_eq!(
            stat(&line(1, "init", 'W', 0, 1)),
            Err("`W` is no state's letter".into())
        );
        assert_eq!(
            stat(&line(1, "init", 'S', 0, 1).replacen(" S ", " SS ", 1)),
            Err("`SS` is no state's letter".into())
        );
        assert_eq!(
            stat(&line(1, "init", 'S', 0, 1).replacen(" 34816 1 ", " 34816 1 x", 1)),
            Err("its flags `x0` is no count".into())
        );
        let unstarted =
            line(1, "init", 'S', 0, 1).replacen(" 0 1 0 1 8818688", " 0 1 0 -1 8818688", 1);
        assert_eq!(stat(&unstarted), Err("its start `-1` is no count".into()));
        let signed =
            line(1, "init", 'S', 0, 1).replacen(" 0 1 0 1 8818688", " 0 1 0 +1 8818688", 1);
        assert_eq!(stat(&signed), Err("its start `+1` is no count".into()));
        let uncounted = line(1, "init", 'S', 0, 1).replacen(" 20 0 1 0 1 ", " 20 0 x 0 1 ", 1);
        assert_eq!(
            stat(&uncounted),
            Err("its count of threads `x` is no count".into())
        );
        assert_eq!(
            stat("1 (init)S 1\n").map(|_| ()),
            Err("it has 1 fields after its command, not 20 or more".into())
        );
    }

    /// Verifies: REQ-OBSERVE-385. Technique: scenario, partition. Oracle:
    /// specification (every thread counted once, by state and by its
    /// process's group; the kernel's threads apart; each `D` thread named
    /// with its process's start and command).
    #[test]
    fn a_walk_counts_threads_by_state_and_group_and_names_the_waiting() {
        let root = tempfile::tempdir().expect("a directory");
        lay(
            root.path(),
            2,
            "kthreadd",
            &[(2, 'S')],
            0x0020_8040,
            "0::/\n",
        );
        lay(
            root.path(),
            12,
            "kworker/0:1",
            &[(12, 'I')],
            0x0420_8060,
            "0::/\n",
        );
        lay(
            root.path(),
            300,
            "cp",
            &[(300, 'D')],
            0x0040_0000,
            "0::/user.slice/user-1000.slice/app.scope\n",
        );
        lay(
            root.path(),
            301,
            "cp",
            &[(301, 'D')],
            0x0040_0000,
            "0::/user.slice/user-1000.slice/app.scope\n",
        );
        lay(
            root.path(),
            400,
            "dconf-service",
            &[(400, 'S'), (402, 'D'), (403, 'R')],
            0x0040_0040,
            "1:name=systemd:/x\n0::/user.slice/user-1000.slice/dconf.service\n",
        );
        std::fs::create_dir_all(root.path().join("proc/self")).expect("made");
        std::fs::create_dir_all(root.path().join("proc/sys")).expect("made");
        let mut walker = Walker::new(root.path());
        let tasks = walker.walk().expect("walked");
        assert_eq!(tasks.threads.of(State::Waiting), 3);
        assert_eq!(tasks.threads.of(State::Running), 1);
        assert_eq!(tasks.threads.total(), 5);
        assert_eq!(
            (
                tasks.kernel.of(State::Sleeping),
                tasks.kernel.of(State::Idle)
            ),
            (1, 1)
        );
        assert_eq!(
            tasks.groups["/user.slice/user-1000.slice/app.scope"].of(State::Waiting),
            2
        );
        assert_eq!(
            tasks.groups["/user.slice/user-1000.slice/dconf.service"].total(),
            3
        );
        let mut waiting: Vec<_> = tasks
            .waiting
            .iter()
            .map(|waiter| {
                (
                    waiter.process,
                    waiter.thread,
                    waiter.command.as_str(),
                    waiter.started,
                )
            })
            .collect();
        waiting.sort_unstable();
        assert_eq!(
            waiting,
            [
                (300, 300, "cp", 4500),
                (301, 301, "cp", 4501),
                (400, 402, "dconf-service", 4600)
            ]
        );
        assert_eq!((tasks.left_out, tasks.unlisted, tasks.cut()), (0, 0, false));
        assert_eq!(tasks.refused, 0);
    }

    /// Verifies: REQ-OBSERVE-385. Technique: state-transition. Oracle:
    /// specification (a process's group read once while it lives; a new
    /// process of the same ID read anew; an ended one forgotten).
    #[test]
    fn a_process_s_group_is_kept_by_its_id_and_start_and_read_anew_for_a_new_one() {
        let root = tempfile::tempdir().expect("a directory");
        lay(
            root.path(),
            500,
            "make",
            &[(500, 'R')],
            0,
            "0::/build.slice\n",
        );
        let mut walker = Walker::new(root.path());
        assert!(
            walker
                .walk()
                .expect("walked")
                .groups
                .contains_key("/build.slice")
        );
        // The list changes; the process is the same: its group is kept.
        std::fs::write(root.path().join("proc/500/cgroup"), "0::/moved.slice\n").expect("laid");
        assert!(
            walker
                .walk()
                .expect("walked")
                .groups
                .contains_key("/build.slice")
        );
        // A new process of the same ID starts later: read anew.
        std::fs::write(
            root.path().join("proc/500/stat"),
            line(500, "make", 'R', 0, 9_999),
        )
        .expect("laid");
        assert!(
            walker
                .walk()
                .expect("walked")
                .groups
                .contains_key("/moved.slice")
        );
        // Its list unreadable: counted, under no group.
        std::fs::remove_dir_all(root.path().join("proc/500")).expect("removed");
        lay(root.path(), 501, "make", &[(501, 'R')], 0, "");
        std::fs::remove_file(root.path().join("proc/501/cgroup")).expect("removed");
        let tasks = walker.walk().expect("walked");
        assert_eq!(tasks.groups[""].total(), 1);
        assert_eq!(tasks.groups.len(), 1);
    }

    /// Verifies: REQ-OBSERVE-385, REQ-OBSERVE-383. Technique:
    /// fault-injection. Oracle: specification (a thread gone between its
    /// listing and its reading is passed over; a process without its
    /// `stat` or its task directory too; a stat not of the form refuses the
    /// walk).
    #[test]
    fn a_thread_gone_mid_walk_is_passed_over_and_a_malformed_one_refused() {
        let root = tempfile::tempdir().expect("a directory");
        lay(
            root.path(),
            600,
            "worker",
            &[(600, 'S'), (601, 'R')],
            0,
            "0::/w.slice\n",
        );
        std::fs::remove_file(root.path().join("proc/600/task/601/stat")).expect("removed");
        std::fs::create_dir_all(root.path().join("proc/700")).expect("made");
        // A process of two threads whose task directory is gone.
        lay(
            root.path(),
            750,
            "gone",
            &[(750, 'S'), (751, 'S')],
            0,
            "0::/\n",
        );
        std::fs::remove_dir_all(root.path().join("proc/750/task")).expect("removed");
        // A leader ended before its other thread, a zombie: that thread
        // said by its process's start and command.
        lay(
            root.path(),
            650,
            "pool",
            &[(650, 'Z'), (651, 'D')],
            0,
            "0::/p.slice\n",
        );
        let tasks = Walker::new(root.path()).walk().expect("walked");
        assert_eq!(tasks.threads.total(), 4);
        assert_eq!(tasks.threads.of(State::Zombie), 1);
        assert_eq!(
            tasks
                .waiting
                .iter()
                .map(|waiter| (waiter.thread, waiter.command.as_str(), waiter.started))
                .collect::<Vec<_>>(),
            [(651, "pool", 4850)]
        );
        std::fs::write(
            root.path().join("proc/600/task/601/stat"),
            "601 (worker) S\n",
        )
        .expect("laid");
        let refused = Walker::new(root.path()).walk().expect_err("malformed");
        assert!(matches!(refused, Error::Malformed { .. }), "{refused:?}");
        std::fs::write(root.path().join("proc/600/stat"), "600 (worker) S\n").expect("laid");
        let leader = Walker::new(root.path()).walk().expect_err("malformed");
        assert!(
            matches!(&leader, Error::Malformed { path, .. } if path.ends_with("proc/600/stat")),
            "{leader:?}"
        );
        assert!(
            Walker::new(&root.path().join("absent"))
                .walk()
                .expect_err("no proc")
                .is_gone()
        );
    }

    /// Verifies: REQ-OBSERVE-385, REQ-OBSERVE-383. Technique: partition.
    /// Oracle: specification (gone passed over, refused passed over and
    /// counted, any other error the walk's end).
    #[test]
    fn a_reading_gone_or_refused_is_passed_over_and_a_refusal_counted() {
        let path = Path::new("/proc/42/task");
        let mut refused = 0;
        assert_eq!(passed_over(Ok(7), &mut refused).ok(), Some(Some(7)));
        let gone: Result<u8, Error> = Err(Error::Gone { path: path.into() });
        assert_eq!(passed_over(gone, &mut refused).ok(), Some(None));
        let denied: Result<u8, Error> = Err(Error::Refused { path: path.into() });
        assert_eq!(passed_over(denied, &mut refused).ok(), Some(None));
        assert_eq!(refused, 1);
        let other: Result<u8, Error> = Err(Error::malformed(path, "x"));
        assert!(matches!(
            passed_over(other, &mut refused),
            Err(Error::Malformed { .. })
        ));
        assert_eq!(refused, 1);
    }

    /// Verifies: REQ-OBSERVE-385. Technique: fault-injection. Oracle:
    /// specification (a task directory that is no directory is no gone
    /// process: the walk says what it met).
    #[test]
    fn a_task_listing_that_fails_otherwise_ends_the_walk_with_its_cause() {
        let root = tempfile::tempdir().expect("a directory");
        lay(
            root.path(),
            800,
            "x",
            &[(800, 'S'), (802, 'S')],
            0,
            "0::/\n",
        );
        std::fs::remove_dir_all(root.path().join("proc/800/task")).expect("removed");
        std::fs::write(root.path().join("proc/800/task"), "not a directory").expect("laid");
        let refused = Walker::new(root.path()).walk().expect_err("no listing");
        assert!(matches!(refused, Error::File { .. }), "{refused:?}");
        // A stat that is a directory fails its read the same way.
        let other = tempfile::tempdir().expect("a directory");
        lay(other.path(), 801, "x", &[(801, 'S')], 0, "0::/\n");
        std::fs::remove_file(other.path().join("proc/801/stat")).expect("removed");
        std::fs::create_dir(other.path().join("proc/801/stat")).expect("made");
        assert!(matches!(
            Walker::new(other.path()).walk(),
            Err(Error::File { .. })
        ));
    }

    /// Verifies: REQ-OBSERVE-385, REQ-OBSERVE-383. Technique: partition.
    /// Oracle: specification (proc(5): the command as its process gave it,
    /// any bytes -- `prctl(PR_SET_NAME)`, or `execve`'s cut at 15 bytes
    /// within a character --; a group's name any bytes its creator gave).
    #[test]
    fn a_command_or_group_that_is_no_utf8_is_taken_with_replacement_characters() {
        let root = tempfile::tempdir().expect("a directory");
        lay(root.path(), 900, "abcdefghijklmn@", &[(900, 'D')], 0, "");
        let stat_file = root.path().join("proc/900/stat");
        let cut: Vec<u8> = std::fs::read(&stat_file)
            .expect("read")
            .into_iter()
            .map(|byte| if byte == b'@' { 0xc3 } else { byte })
            .collect();
        std::fs::write(&stat_file, cut).expect("laid");
        std::fs::write(root.path().join("proc/900/cgroup"), b"0::/app-\xff.scope\n").expect("laid");
        let tasks = Walker::new(root.path()).walk().expect("walked");
        assert_eq!(tasks.threads.of(State::Waiting), 1);
        let waiter = &tasks.waiting[0];
        assert_eq!(
            (waiter.command.as_str(), waiter.group.as_str()),
            ("abcdefghijklmn\u{fffd}", "/app-\u{fffd}.scope")
        );
    }

    /// Verifies: REQ-OBSERVE-385. Technique: boundary. Oracle:
    /// specification (at most [`MOST`] threads of processes a walk, the
    /// kernel's threads not counted to it; what is left out counted from
    /// the processes' `stat`; one fewer is no cut).
    #[test]
    fn a_walk_reads_at_most_its_bound_of_processes_threads_and_counts_the_rest() {
        let root = tempfile::tempdir().expect("a directory");
        let threads: Vec<(u32, char)> = (1..=u32::try_from(MOST).expect("fits"))
            .map(|tid| (tid, 'S'))
            .collect();
        lay(root.path(), 1, "many", &threads, 0, "0::/many.slice\n");
        for kernel in [20_001, 20_002] {
            lay(
                root.path(),
                kernel,
                "kworker",
                &[(kernel, 'I')],
                0x0020_8060,
                "0::/\n",
            );
        }
        let whole = Walker::new(root.path()).walk().expect("walked");
        assert_eq!(
            (
                whole.threads.total(),
                whole.kernel.total(),
                whole.left_out,
                whole.cut()
            ),
            (u32::try_from(MOST).expect("fits"), 2, 0, false)
        );
        lay(
            root.path(),
            20_000,
            "two",
            &[(20_000, 'R'), (30_000, 'R')],
            0,
            "0::/two.slice\n",
        );
        let cut = Walker::new(root.path()).walk().expect("walked");
        assert_eq!(
            (
                cut.threads.total(),
                cut.kernel.total(),
                cut.left_out,
                cut.unlisted,
                cut.cut()
            ),
            (u32::try_from(MOST).expect("fits"), 2, 2, 0, true)
        );
    }

    /// Verifies: REQ-OBSERVE-385. Technique: partition. Oracle:
    /// specification (a process whose `stat` counts one thread is read by
    /// that `stat` alone, its task directory never listed: an entry there
    /// that is no thread of it now is not counted; one of two threads has
    /// it listed).
    #[test]
    fn a_process_of_one_thread_is_read_by_its_stat_alone() {
        let root = tempfile::tempdir().expect("a directory");
        lay(
            root.path(),
            960,
            "single",
            &[(960, 'S')],
            0,
            "0::/s.slice\n",
        );
        let stale = root.path().join("proc/960/task/961");
        std::fs::create_dir_all(&stale).expect("made");
        std::fs::write(stale.join("stat"), line(961, "single", 'D', 0, 5160)).expect("laid");
        let one = Walker::new(root.path()).walk().expect("walked");
        assert_eq!((one.threads.total(), one.waiting.len()), (1, 0));
        std::fs::write(
            root.path().join("proc/960/stat"),
            counted_line(960, "single", 'S', 0, 5160, 2),
        )
        .expect("laid");
        let two = Walker::new(root.path()).walk().expect("walked");
        assert_eq!((two.threads.total(), two.waiting.len()), (2, 1));
    }

    /// Verifies: REQ-OBSERVE-385. Technique: boundary. Oracle:
    /// specification (a bound reached within a process leaves its other
    /// threads out, counted; the list's bound leaves its later entries
    /// unread, counted; the kernel's threads are read under the list's
    /// bound alone).
    #[test]
    fn each_bound_says_what_it_left_out() {
        let root = tempfile::tempdir().expect("a directory");
        lay(
            root.path(),
            10,
            "kthreadd",
            &[(10, 'S')],
            0x0020_8040,
            "0::/\n",
        );
        lay(
            root.path(),
            20,
            "pool",
            &[(20, 'S'), (21, 'S'), (22, 'D'), (23, 'S')],
            0,
            "0::/pool.slice\n",
        );
        lay(root.path(), 30, "late", &[(30, 'R')], 0, "0::/late.slice\n");
        lay(
            root.path(),
            40,
            "kworker",
            &[(40, 'I')],
            0x0020_8060,
            "0::/\n",
        );
        // Three threads of processes: the pool's leader, 21 and 22; 23 and
        // the late process's one left out; both kernel threads read.
        let within = Walker::new(root.path()).walked(3, 10).expect("walked");
        assert_eq!(
            (
                within.threads.total(),
                within.kernel.total(),
                within.left_out,
                within.unlisted
            ),
            (3, 2, 2, 0)
        );
        assert_eq!(within.waiting.len(), 1);
        // Two entries of the list: the kernel thread and the pool read,
        // the late process and the second kernel thread unread.
        let listed = Walker::new(root.path()).walked(100, 2).expect("walked");
        assert_eq!(
            (
                listed.threads.total(),
                listed.kernel.total(),
                listed.left_out,
                listed.unlisted,
                listed.cut()
            ),
            (4, 1, 0, 2, true)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OBSERVE-385, REQ-OBSERVE-383. Technique: property.
        /// Oracle: specification (any command, state, flags and start the
        /// kernel could write are read as written).
        #[test]
        fn any_stat_the_kernel_could_write_is_read_as_written(
            command in "[ -~]{0,15}",
            state in proptest::sample::select(State::ALL.to_vec()),
            flags in any::<u64>(),
            start in any::<u64>(),
        ) {
            let read = stat(&line(42, &command, state.letter(), flags, start)).expect("the kernel's form");
            prop_assert_eq!(read, Stat {
                command,
                state,
                kernel: flags & 0x0020_0000 != 0,
                started: start,
                threads: 1,
            });
        }
    }
}

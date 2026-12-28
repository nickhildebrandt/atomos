// SPDX-License-Identifier: Apache-2.0

//! The processes a process started, and theirs: every process the kernel
//! lists in `/proc`, each with the parent its `stat` names
//! (`proc_pid_stat(5)`), followed down from the process -- how a test finds
//! a process of its own -- a server it started, a program held in a
//! sandbox it made -- by how it came to be, never by what it carries.
//!
//! **Why by descent, never by what a process carries.** A build machine
//! runs several gates at once, each the same tests: a process found among
//! every process of the machine by what it carries -- a word on its command
//! line, a path -- is another run's as often as it is this one's. The
//! sandbox's test took another gate's held program for its own, let it go,
//! and left its own held: two cases failed on every run beside such a gate
//! (2026-12-21). The processes a test started are its own by construction;
//! nothing another run starts is among them (CONTRIBUTING.md §5d rule 43).
//! Each process's parent is read, and nothing else of it.
//!
//! **Why the parents, never each task's list of children.** The kernel's
//! lists (`/proc/<pid>/task/<tid>/children`, and the tasks in
//! `/proc/<pid>/task`) resume, between two reads and between two entries
//! of one, by their position in a list that changes meanwhile: where a
//! child before it is reaped, or a thread before it ends, a living child
//! or thread after it is passed by (`get_children_pid`'s "we might miss
//! some children here", `next_tid` and `first_tid` in `fs/proc/`).
//! A test process of many threads, each starting and reaping children,
//! lost a waiting child of its own so, one run in hundreds (2026-12-24).
//! The listing of `/proc` resumes by process number (`next_tgid`), so a
//! process that lives while it is read is listed whatever else ends; and a
//! child names its parent as long as both live.
//!
//! **What a listing is.** The kernel's word at the moment each process is
//! read: a process that ends meanwhile, or starts, may be read either way,
//! and a caller waiting for a process asks again rather than trusting one
//! look. A process whose parent ends is given to init or to a subreaper,
//! and is no descendant from then on -- a daemon's double fork leaves its
//! parent behind so. A listing reads every process's `stat`: on a build
//! machine of 10,149 processes one took 158 ms at the median and 200 ms at
//! the 95th percentile (2026-12-24), so a test looks once per question,
//! not in a tight loop.
//!
//! **Whether a process has ended** is waited for as the kernel says it
//! ([`ended_within`]): its pidfd turns readable as it ends (`pidfd_open(2)`),
//! and the wait blocks in `poll(2)` until then or until its bound -- never a
//! look, a pause and another look (CONTRIBUTING.md §5d rule 44).

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{PidfdFlags, pidfd_open};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

use crate::timeout::Timeout;

/// The processes `process` started, and theirs, as the machine's kernel
/// has them now; never `process` itself. A process that lives, and whose
/// forebears up to `process` live, while it is read is listed.
#[must_use]
pub fn descendants(process: u32) -> Vec<u32> {
    descended(&parented_under(Path::new("/proc")), process)
}

/// The processes `process` started, and theirs, each stopped (`SIGSTOP`)
/// as it is found, `process` first, and looked for again until a look finds
/// nothing new: a stopped process starts nothing, so a process forked while
/// a look reads is found by the next, and what is found can all be ended
/// (CONTRIBUTING.md §5d rule 43). A process the signal no longer reaches --
/// one ending -- is listed as it is.
pub(crate) fn stopped_descendants(process: u32) -> Vec<u32> {
    stopped_under(
        &|| parented_under(Path::new("/proc")),
        process,
        &mut |pid| {
            let _ = i32::try_from(pid).ok().and_then(Pid::from_raw).map(|pid| {
                atomos_syscall_process::process::kill_process(
                    pid,
                    atomos_syscall_process::process::Signal::STOP,
                )
            });
        },
    )
}

/// [`stopped_descendants`], each process handed to `stop` as it is found
/// and every look taken by `look`: `process` first, then each look's new
/// descendants, until a look finds none.
fn stopped_under(
    look: &dyn Fn() -> BTreeMap<u32, Vec<u32>>,
    process: u32,
    stop: &mut dyn FnMut(u32),
) -> Vec<u32> {
    stop(process);
    let mut found: Vec<u32> = Vec::new();
    loop {
        let new: Vec<u32> = descended(&look(), process)
            .into_iter()
            .filter(|pid| !found.contains(pid))
            .collect();
        if new.is_empty() {
            return found;
        }
        for pid in new {
            stop(pid);
            found.push(pid);
        }
    }
}

/// Every process the `proc` filesystem at `proc` lists by number, by the
/// parent its `stat` names. A process whose `stat` cannot be read has
/// ended, and is none.
fn parented_under(proc: &Path) -> BTreeMap<u32, Vec<u32>> {
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for entry in std::fs::read_dir(proc).into_iter().flatten().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse().ok())
        else {
            continue;
        };
        let parent = std::fs::read(entry.path().join("stat"))
            .ok()
            .as_deref()
            .and_then(parent_of);
        if let Some(parent) = parent {
            children.entry(parent).or_default().push(pid);
        }
    }
    children
}

/// The processes below `process` in `children`, each by its parent: a
/// parent read twice -- a number taken again by a process started while
/// the listing was read -- leads nowhere twice, nor back to `process`.
fn descended(children: &BTreeMap<u32, Vec<u32>>, process: u32) -> Vec<u32> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::from([process]);
    let mut next = vec![process];
    while let Some(parent) = next.pop() {
        for &child in children.get(&parent).into_iter().flatten() {
            if seen.insert(child) {
                found.push(child);
                next.push(child);
            }
        }
    }
    found
}

/// The parent a process's `stat` names: its fourth field, the second after
/// the parenthesised name -- which may hold any byte but nought, a
/// parenthesis and bytes of no UTF-8 among them; the fields after it are
/// ASCII.
fn parent_of(stat: &[u8]) -> Option<u32> {
    let closed = stat.iter().rposition(|byte| *byte == b')')?;
    std::str::from_utf8(&stat[closed + 1..])
        .ok()?
        .split_ascii_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// Whether `process` has ended within `within`: ended and not yet reaped
/// -- a zombie -- or gone. The wait blocks until the kernel says so, its
/// pidfd readable, or until `within` has passed. A process already reaped,
/// or an ID no process has, has ended; an ID reused since by another process
/// is that process's, as every ID is, so a caller waits for a process it
/// knows is not reaped yet, or one whose parent it is -- or takes the
/// process while it knows it lives ([`Followed::of`]) and waits later.
///
/// # Errors
///
/// As [`Followed::of`] and [`Followed::ended_within`].
pub fn ended_within(process: u32, within: Timeout) -> Result<bool, Errno> {
    ended_by(process, within.duration())
}

/// [`ended_within`] with a bound of any length: its tests show a bound of
/// none, which no category is.
pub(crate) fn ended_by(process: u32, bound: Duration) -> Result<bool, Errno> {
    Followed::of(process)?.ended_by(bound)
}

/// A process a test waits for the end of, named by a descriptor of its
/// own from the moment it is taken (`pidfd_open(2)`): a process the test
/// is not the parent of -- an orphan the test's reaper takes, a program's
/// helper -- whose end comes after something the test does, and whose ID,
/// once it is reaped and the ID taken by another, names that other
/// process. Taken while the test knows it lives, it is waited for as
/// itself whatever happens to its ID meanwhile.
#[derive(Debug)]
pub struct Followed {
    /// Its pidfd; none where it had ended already when it was taken.
    named: Option<OwnedFd>,
}

impl Followed {
    /// `process` taken: a descriptor of it opened now.
    ///
    /// # Errors
    ///
    /// What the kernel answered to `pidfd_open(2)` -- but [`Errno::SRCH`],
    /// a process gone, and [`Errno::INVAL`], an ID that names no process
    /// now: one its reaper is releasing, its ID found an instant before it
    /// is let go (`pidfd_prepare`, no task of the ID's thread group left),
    /// as a reaper that waits for its orphans as they end -- the runner's
    /// stage -- does at any moment. Both are a process that has ended.
    pub fn of(process: u32) -> Result<Self, Errno> {
        let Some(pid) = i32::try_from(process).ok().and_then(Pid::from_raw) else {
            return Ok(Self { named: None });
        };
        match pidfd_open(pid, PidfdFlags::empty()) {
            Err(Errno::SRCH | Errno::INVAL) => Ok(Self { named: None }),
            opened => opened.map(|named| Self { named: Some(named) }),
        }
    }

    /// Whether it has ended within `within` of now: ended and not yet
    /// reaped, or gone. The wait blocks until the kernel says so, its pidfd
    /// readable, or until `within` has passed.
    ///
    /// # Errors
    ///
    /// What the kernel answered to `poll(2)`; a signal handled meanwhile
    /// ([`Errno::INTR`]) is no answer, and the wait goes on for the time
    /// left (the kit's own `polled` module).
    pub fn ended_within(&self, within: Timeout) -> Result<bool, Errno> {
        self.ended_by(within.duration())
    }

    /// Whether it has ended now, waiting for nothing: ended and not yet
    /// reaped, or gone.
    ///
    /// # Errors
    ///
    /// What the kernel answered to `poll(2)`.
    pub fn ended(&self) -> Result<bool, Errno> {
        self.ended_by(Duration::ZERO)
    }

    /// [`Followed::ended_within`] with a bound of any length: its tests
    /// show a bound of none, which no category is.
    pub(crate) fn ended_by(&self, bound: Duration) -> Result<bool, Errno> {
        let Some(named) = &self.named else {
            return Ok(true);
        };
        let deadline = Instant::now() + bound;
        let ready = crate::polled::within(deadline, |left| {
            poll(&mut [PollFd::new(named, PollFlags::IN)], Some(left))
        })?;
        Ok(ready > 0)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::process::Stdio;
    use std::time::Duration;

    use proptest::collection::vec;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{
        Followed, Pid, descendants, descended, ended_by, ended_within, parent_of, parented_under,
        stopped_under,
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

    /// State transition of a process taken while it lives, oracle
    /// `pidfd_open(2)`'s contract: its descriptor says it runs, then that it
    /// ended -- after it was reaped too, when its ID may be another's.
    #[test]
    fn a_process_taken_while_it_lives_is_waited_for_as_itself() {
        let mut child = crate::run::command("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("cat runs");
        let followed = Followed::of(child.id()).expect("taken");
        assert_eq!(followed.ended_by(Duration::ZERO), Ok(false), "it runs");
        drop(child.stdin.take());
        assert!(
            crate::run::reaped(&mut child, Timeout::Answer)
                .expect("cat ended")
                .success()
        );
        assert_eq!(
            followed.ended_by(Duration::ZERO),
            Ok(true),
            "ended and reaped, by its own descriptor"
        );
        assert_eq!(
            Followed::of(u32::MAX)
                .expect("taken")
                .ended_by(Duration::ZERO),
            Ok(true),
            "no process's ID"
        );
    }

    /// Boundary values of the ID, oracle `pidfd_open(2)`'s range: nought and
    /// one past `i32` are no process's.
    /// Verifies: STD-TEST-12
    #[test]
    fn an_id_no_process_has_has_ended() {
        assert_eq!(ended_within(0, Timeout::Answer), Ok(true));
        assert_eq!(ended_within(u32::MAX, Timeout::Answer), Ok(true));
    }

    /// Equivalence classes of a process's `stat`, oracle `proc_pid_stat(5)`:
    /// the parent after a name holding parentheses, spaces, a state's letter
    /// or bytes of no UTF-8; no parenthesis, no field after the state, a
    /// field that is no number, and a tail of no UTF-8 name none.
    #[test]
    fn a_process_s_parent_is_the_second_field_after_its_name() {
        assert_eq!(parent_of(b"4711 (openssl) S 42 4711 4711 0 -1"), Some(42));
        assert_eq!(parent_of(b"4711 (a) S 7 (b)) R 9 1"), Some(9));
        assert_eq!(parent_of(b"4711 (sshd: S 1) Z 3 4711"), Some(3));
        assert_eq!(parent_of(b"4711 (\xff\xfe) S 5 4711"), Some(5));
        assert_eq!(parent_of(b"no parenthesis"), None);
        assert_eq!(parent_of(b"4711 (cat) S"), None);
        assert_eq!(parent_of(b"4711 (cat) S -1"), None);
        assert_eq!(parent_of(b"4711 (cat) S \xff 1"), None);
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]
        /// The parent of any name the kernel may give a process -- any bytes
        /// but nought, parentheses and spaces among them -- is read whole.
        #[test]
        fn the_parent_is_read_whatever_the_name_holds(
            name in vec(1_u8.., 0..32),
            parent in any::<u32>(),
        ) {
            let mut stat = b"4711 (".to_vec();
            stat.extend(name);
            stat.extend(format!(") S {parent} 4711 0").bytes());
            prop_assert_eq!(parent_of(&stat), Some(parent));
        }
    }

    #[test]
    fn descendants_are_followed_down_by_each_process_s_parent() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let proc = temporary.path();
        let process = |pid: &str, stat: Option<&[u8]>| {
            let directory = proc.join(pid);
            std::fs::create_dir_all(&directory).expect("a process");
            if let Some(stat) = stat {
                std::fs::write(directory.join("stat"), stat).expect("its stat");
            }
        };
        // 10's children 11 and 12, 12's name a riddle and 11's no UTF-8;
        // its grandchild 13; a process of another parent; a number taken
        // again by a process whose parent is 13, which would lead back to 10.
        process("10", Some(b"10 (test) S 13 10 10".as_slice()));
        process("11", Some(b"11 (\xffcat) S 10 10 10".as_slice()));
        process("12", Some(b"12 (x) S 99 (y) S 10 10 10".as_slice()));
        process("13", Some(b"13 (sh) S 11 10 10".as_slice()));
        process("20", Some(b"20 (other) S 1 20 20".as_slice()));
        // A process that ended while the listing was read, one whose stat
        // names no parent, and what `/proc` holds beside processes.
        process("14", None);
        process("15", Some(b"15 (z)".as_slice()));
        process("self", Some(b"10 (test) S 13 10 10".as_slice()));
        std::fs::write(proc.join("17"), "a file, no process").expect("a file");
        let parented = parented_under(proc);
        let mut found = descended(&parented, 10);
        found.sort_unstable();
        assert_eq!(found, [11, 12, 13]);
        let mut own = parented.get(&10).cloned().unwrap_or_default();
        own.sort_unstable();
        assert_eq!(own, [11, 12], "its children alone");
        assert_eq!(descended(&parented, 9), Vec::<u32>::new());
        assert!(parented_under(&proc.join("nowhere")).is_empty());
    }

    #[test]
    fn a_process_this_one_started_is_listed_as_its_descendant() {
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

    /// Breaker of the listing by each task's children, which resumes by
    /// position: a waiting child, started after siblings that are ended and
    /// reaped one by one while it is looked for, is listed at every look.
    /// The siblings wait on their input, which a thread closes once the first
    /// look is taken, one at a time, each reaped before the next.
    #[test]
    fn a_waiting_child_is_listed_while_siblings_started_before_it_are_reaped() {
        let started = |program: &str| {
            crate::run::command(program)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .expect("it runs")
        };
        let siblings: Vec<std::process::Child> = (0..160).map(|_| started("cat")).collect();
        let mut waiting = started("cat");
        let (looked, first_look) = std::sync::mpsc::channel();
        let reaping = std::thread::spawn(move || {
            first_look.recv().expect("the first look");
            for mut sibling in siblings {
                drop(sibling.stdin.take());
                assert!(
                    crate::run::reaped(&mut sibling, crate::timeout::Timeout::Answer)
                        .expect("reaped")
                        .success()
                );
            }
        });
        let mut looks = 0_u32;
        while looks == 0 || !reaping.is_finished() {
            let own = descendants(std::process::id());
            assert!(
                own.contains(&waiting.id()),
                "look {looks}: {own:?} lacks {}",
                waiting.id()
            );
            if looks == 0 {
                looked.send(()).expect("the reaping thread told");
            }
            looks += 1;
        }
        reaping.join().expect("every sibling reaped");
        drop(waiting.stdin.take());
        assert!(
            crate::run::reaped(&mut waiting, crate::timeout::Timeout::Answer)
                .expect("cat ended")
                .success()
        );
    }

    /// Scenario, oracle the shell's own word: a process that started one
    /// and waits for it lists it, its parent as its `stat` names it, and the
    /// process it started lists none.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_held_process_lists_what_it_started() {
        use std::io::BufRead as _;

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
        let stat = std::fs::read(format!("/proc/{sleeping}/stat")).expect("its stat");
        assert_eq!(parent_of(&stat), Some(shell.id()));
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
        assert!(
            crate::run::reaped(&mut shell, crate::timeout::Timeout::Answer)
                .expect("sh ended")
                .success()
        );
    }

    /// State transition, oracle the module's words: each process is stopped
    /// as it is found, the first one first, and the walk is made again until
    /// it finds nothing new -- fake looks in which a process's child shows
    /// only from the look after its parent was stopped, as one forked while
    /// the earlier look read does: each is found, and theirs, each stopped
    /// once. One look alone finds 31 only.
    /// Verifies: STD-TEST-12
    #[test]
    fn each_process_found_is_stopped_and_looked_for_again_until_nothing_new() {
        let stopped = std::cell::RefCell::new(Vec::new());
        // 30 started 31; 31 forked 32, and 32 forked 33, each while the look
        // before read.
        let look = || {
            let stopped = stopped.borrow();
            let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::from([(30, vec![31])]);
            if stopped.contains(&31) {
                children.insert(31, vec![32]);
            }
            if stopped.contains(&32) {
                children.insert(32, vec![33]);
            }
            children
        };
        let found = stopped_under(&look, 30, &mut |pid| stopped.borrow_mut().push(pid));
        assert_eq!(found, [31, 32, 33]);
        assert_eq!(*stopped.borrow(), [30, 31, 32, 33]);
    }
}

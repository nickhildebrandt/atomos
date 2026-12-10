// SPDX-License-Identifier: Apache-2.0

//! Processes followed: starting one, signalling one, and what `/proc` says of a
//! thread -- its process, its start, the call it is in.

use std::collections::HashMap;
use std::os::fd::{AsRawFd as _, OwnedFd};

use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags};

use super::{
    Answer, Answering, Asked, CLONE_PARENT, Credentials, FORK_FOLLOWED, Forking, PIDFD_THREAD,
};

impl Answering {
    /// Children started since a thread asked to start one: who it is, written
    /// down for them. Kept while the thread may still be starting it -- a
    /// thread let go on its call reads as running until it is through -- and
    /// for a second at most.
    pub(super) fn settle_forks(&mut self) {
        let pending = std::mem::take(&mut self.forking);
        // Starts of one process at once -- its threads forking side by side --
        // whose children cannot be told apart: each is found only once there
        // are as many new children as starts.
        // Per process: how many starts are pending, and the children it had
        // when the first of them asked -- every child since is one of theirs.
        let mut starts: HashMap<u32, (usize, std::time::Instant, Vec<u32>)> = HashMap::new();
        for item in &pending {
            let entry = starts
                .entry(item.process)
                .or_insert_with(|| (0, item.since, item.before.clone()));
            entry.0 += 1;
            if item.since < entry.1 {
                entry.1 = item.since;
                entry.2.clone_from(&item.before);
            }
        }
        for mut item in pending {
            let what = item.what.clone();
            // Ended -- gone, or a zombie, whose children the kernel gave the
            // namespace's init as it exited -- or through its call.
            let ended = process_ended(item.process);
            let through = ended
                || match in_call(item.by) {
                    Calling::Running => false,
                    Calling::Waiting(call) => call != i64::from(item.call),
                    // The thread ended and its process lives on: the child
                    // is the process's, and is handed down below.
                    Calling::Gone => true,
                };
            match &item.beside {
                None => {
                    self.hand_down(item.process, &what);
                    let (pending_starts, before) = starts
                        .get(&item.process)
                        .map_or((1, &item.before), |(count, _, first)| (*count, first));
                    let new = children(item.process)
                        .iter()
                        .filter(|child| !before.contains(child))
                        .count();
                    item.found |= new >= pending_starts;
                }
                // Beside the caller, among its parent's children: the new one,
                // written down as soon as it is there, on every pass, since a
                // caller busy in its own code after the call is not "through"
                // to /proc. Where the parent started another at the same
                // moment, the one bearing the caller's name -- as a child
                // `clone` started does until it runs another program -- and
                // where that does not settle it, which is the caller's cannot
                // be known.
                // Found already: a later child of the parent is not this one.
                Some(_) if item.found => {}
                Some((parent, known)) => {
                    let new: Vec<u32> = children(*parent)
                        .into_iter()
                        .filter(|child| !known.contains(child))
                        .collect();
                    let named: Vec<u32> = new
                        .iter()
                        .copied()
                        .filter(|child| command_of(*child) == item.command)
                        .collect();
                    // Told apart by name only where the parent's is another.
                    let distinct = command_of(*parent) != item.command;
                    let settled = through || item.since.elapsed() >= FORK_FOLLOWED;
                    // Whether the one new child can be nobody else's: the
                    // parent has no start of its own under way -- one that
                    // went through before had its child written down as the
                    // parent's, which is kept -- or taking the parent's for
                    // the caller's would change nothing, both being alike.
                    let only = settled
                        && new.len() == 1
                        && (!starts.contains_key(parent) || self.credentials(*parent) == what);
                    let chosen = match (settled, new.as_slice(), named.as_slice()) {
                        // Before the call is through, only a child that bears
                        // the caller's name, which the parent's cannot.
                        (false, _, [child]) if distinct => Some(Some(*child)),
                        (false, _, _) | (true, [], _) => None,
                        // Through: the one new child where it can be nobody
                        // else's -- not where the parent is starting one too,
                        // and the caller's `clone` may have failed or its
                        // child be gone already (provenance R3) -- or of
                        // several the one with the caller's name; else nobody
                        // can say.
                        (true, [child], _) if only => Some(Some(*child)),
                        (true, _, [child]) if distinct => Some(Some(*child)),
                        (true, _, _) => Some(None),
                    };
                    match chosen {
                        None => {}
                        Some(Some(child)) => {
                            item.found = true;
                            self.who
                                .entry(child)
                                .or_insert_with(|| (started_of(child), what.clone()));
                        }
                        Some(None) => {
                            self.report.broken.get_or_insert_with(|| {
                                format!(
                                    "{} (process {}) started a child beside itself while its \
                                     parent started another, so which is its cannot be known \
                                     (provenance R3): the run is invalid",
                                    item.command, item.process
                                )
                            });
                        }
                    }
                }
            }
            // Ended not by `exit_group` but at a signal the kernel sent
            // (`SIGSEGV`), which the filter does not see, before the child it
            // started was found: who that one is cannot be known, so the run
            // is not to be trusted, and says why (sandbox-security.md, R3).
            if ended
                && !item.ended
                && !item.found
                && item.beside.is_none()
                && what != Credentials::default()
            {
                self.report.broken.get_or_insert_with(|| {
                    format!(
                        "{} (process {}), which was {}:{}, ended at a signal from the \
                         kernel while it started another, so who that one is cannot be \
                         known (provenance R3): the run is invalid",
                        item.command, item.process, what.uid.effective, what.gid.effective
                    )
                });
            }
            if !through && item.since.elapsed() < FORK_FOLLOWED {
                self.forking.push(item);
            }
        }
    }

    /// `fork`, `vfork`, or `clone` of a process: its children are written
    /// down once it is there ([`Self::settle_forks`]).
    pub(super) fn forking(&mut self, tid: u32, call: i32, flags: u64) -> Answer {
        if !self.who.is_empty() {
            // Beside the caller, a child of the caller's parent: who that is
            // has children already, and the new one is the one that was not.
            let what = self.credentials(tid);
            let beside = (flags & CLONE_PARENT != 0)
                .then(|| status_field(tgid_of(tid).unwrap_or(tid), "PPid:"))
                .flatten()
                .map(|parent| (parent, children(parent)));
            self.forking.push(Forking {
                by: tid,
                process: tgid_of(tid).unwrap_or(tid),
                ended: false,
                before: if flags & CLONE_PARENT == 0 {
                    children(tgid_of(tid).unwrap_or(tid))
                } else {
                    Vec::new()
                },
                found: false,
                what,
                command: command_of(tid),
                call,
                since: std::time::Instant::now(),
                beside,
            });
        }
        Answer::Continue
    }

    /// A signal that may end processes without `exit_group`: who they are is
    /// written down for their children first, as their ending would. `target`
    /// as kill(2) takes it: a process, 0 for the sender's group, -1 for
    /// every process, or a group negated.
    pub(super) fn signalling(&mut self, asked: &Asked<'_>, target: i32, signal: u64) -> Answer {
        if self.who.is_empty() || signal == 0 {
            return Answer::Continue;
        }
        // Numbered in another PID namespace, the target is not this /proc's.
        if !asked.in_home_pids() {
            return Answer::Continue;
        }
        let tid = asked.request.pid;
        let targets: Vec<u32> = match target {
            1.. => vec![target.unsigned_abs()],
            0 => group_of(tid).map_or_else(Vec::new, in_group),
            -1 => processes(),
            _ => in_group(target.unsigned_abs()),
        };
        for process in targets {
            let what = self.credentials(process);
            self.hand_down(process, &what);
            // A start it had finished is handed down now: its ending at this
            // signal leaves nobody of unknown provenance.
            for item in &mut self.forking {
                if item.process == process
                    && !matches!(in_call(item.by), Calling::Waiting(call) if call == i64::from(item.call))
                {
                    item.ended = true;
                }
            }
        }
        Answer::Continue
    }
}

/// A thread's command name.
pub(super) fn comm(tid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{tid}/comm"))
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// When a thread started, in clock ticks since boot: with its id, who it is.
pub(super) fn started_of(pid: u32) -> u64 {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return 0;
    };
    starttime(&stat).unwrap_or(0)
}

/// Whether a process has ended: gone, or a zombie its parent has not yet
/// waited for -- either way, its children are no longer its own. Each of
/// its threads is asked: a leader that ended on its own (`pthread_exit`) is
/// `Z` while the others run on, and the children are theirs.
fn process_ended(pid: u32) -> bool {
    let Ok(threads) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return true;
    };
    !threads.flatten().any(|thread| {
        std::fs::read_to_string(thread.path().join("stat")).is_ok_and(|stat| {
            stat.rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .is_some_and(|state| !matches!(state, "Z" | "X"))
        })
    })
}

/// A process's name (`comm`), empty where it is gone.
pub(super) fn command_of(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map_or_default(|name| name.trim_end().to_owned())
}

/// The starttime in what `/proc/<pid>/stat` says: after the command name,
/// which can hold anything but ends at the last closing parenthesis, the
/// twentieth field from there.
fn starttime(stat: &str) -> Option<u64> {
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(19))
        .and_then(|field| field.parse().ok())
}

/// The call a thread is in, as `/proc/<tid>/syscall` says: none when it is
/// running, or gone.
pub(super) fn in_call(tid: u32) -> Calling {
    let Ok(said) = std::fs::read_to_string(format!("/proc/{tid}/syscall")) else {
        return Calling::Gone;
    };
    match said.split_whitespace().next() {
        Some(number) => number.parse().map_or(Calling::Running, Calling::Waiting),
        None => Calling::Gone,
    }
}

/// What `/proc/<tid>/syscall` says a thread is doing.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Calling {
    /// Waiting in this call (or `-1`, in none).
    Waiting(i64),
    /// On a processor: in its own code, or in a call it was let go on.
    Running,
    /// Ended.
    Gone,
}

/// A field of `/proc/<tid>/status`.
pub(super) fn status_field(tid: u32, name: &str) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .and_then(|value| value.trim().parse::<u32>().ok())
}

/// A thread or process id as the calls that take one want it.
fn pid_of(id: u32) -> Result<Pid, Errno> {
    i32::try_from(id)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or(Errno::SRCH)
}

/// A pidfd a descriptor of the thread `tid` can be taken through.
///
/// A descriptor is its process's, which the threads share, and the asker is
/// a thread -- rustc's threads stat what they opened. The asking thread's own
/// pidfd (`PIDFD_THREAD`, Linux 6.9); a kernel that does not know the flag
/// refuses it (EINVAL), and there the process's, through its first thread.
/// Without the flag a thread that is not the first has no pidfd at all, which
/// kernels have said differently: EINVAL on Linux 6.12, ENOENT on 6.17.
pub(super) fn pidfd_of(tid: u32) -> Result<OwnedFd, Errno> {
    match rustix::process::pidfd_open(pid_of(tid)?, PIDFD_THREAD) {
        Err(Errno::INVAL) => {
            let process = tgid_of(tid).ok_or(Errno::SRCH)?;
            rustix::process::pidfd_open(pid_of(process)?, PidfdFlags::empty())
        }
        found => found,
    }
}

/// A thread's process and its own id, as the innermost PID namespace it is
/// in numbers them -- the one whose /proc it sees.
pub(super) fn own_ids(tid: u32) -> Option<(u32, u32)> {
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    let innermost = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|value| value.split_whitespace().last())
            .and_then(|value| value.parse::<u32>().ok())
    };
    Some((innermost("NStgid:")?, innermost("NSpid:")?))
}

/// A thread's process (proc(5): `Tgid` in `/proc/<tid>/status`).
pub(super) fn tgid_of(tid: u32) -> Option<u32> {
    status_field(tid, "Tgid:")
}

/// A process's group (proc(5): the fifth field of `/proc/<pid>/stat`).
fn group_of(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(2)?
        .parse()
        .ok()
}

/// Every process there is.
pub(super) fn processes() -> Vec<u32> {
    std::fs::read_dir("/proc").map_or_else(
        |_| Vec::new(),
        |entries| {
            entries
                .flatten()
                .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
                .collect()
        },
    )
}

/// The processes in a group.
fn in_group(group: u32) -> Vec<u32> {
    processes()
        .into_iter()
        .filter(|pid| group_of(*pid) == Some(group))
        .collect()
}

/// The process a pidfd stands for (proc(5): `Pid` in its fdinfo), if it is
/// in this PID namespace and still there.
pub(super) fn pidfd_process(pidfd: &OwnedFd) -> Option<i32> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd())).ok()?;
    let pid: i32 = info
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))?
        .trim()
        .parse()
        .ok()?;
    (pid > 0).then_some(pid)
}

/// Where a thread's ids came from: its process, if it is another thread of
/// it, or else its parent.
pub(super) fn origin(tid: u32) -> Option<u32> {
    let process = tgid_of(tid)?;
    if process != tid {
        return Some(process);
    }
    status_field(tid, "PPid:")
}

/// The processes a process's threads started that are still there: those
/// whose parent it is (proc(5), `PPid`). Not `/proc/<tid>/children`, which
/// needs `CONFIG_PROC_CHILDREN` and is exact only while every thread is
/// stopped.
pub(super) fn children(tgid: u32) -> Vec<u32> {
    processes()
        .into_iter()
        .filter(|pid| *pid != tgid && status_field(*pid, "PPid:") == Some(tgid))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{pidfd_of, starttime};

    #[test]
    fn a_thread_s_descriptor_is_taken_through_its_own_pidfd() {
        // A thread that is not its process's first, holding a descriptor:
        // what is taken through its pidfd is the same file. Linux 6.17
        // refuses such a thread a pidfd without PIDFD_THREAD (ENOENT), which
        // once left rustc's threads unable to stat what they had opened.
        let file = std::fs::File::open("/proc/self/exe").expect("a file");
        let (sent, received) = std::sync::mpsc::channel();
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            sent.send(rustix::thread::gettid()).expect("sent");
            wait.recv().ok();
        });
        let tid = received.recv().expect("its id");
        let pidfd = pidfd_of(u32::try_from(tid.as_raw_nonzero().get()).expect("an id"))
            .expect("a pidfd of a thread that is not the first");
        let taken = rustix::process::pidfd_getfd(
            &pidfd,
            std::os::fd::AsRawFd::as_raw_fd(&file),
            rustix::process::PidfdGetfdFlags::empty(),
        )
        .expect("taken through it");
        let (mine, its) = (
            rustix::fs::fstat(&file).expect("mine"),
            rustix::fs::fstat(&taken).expect("its"),
        );
        assert_eq!((mine.st_dev, mine.st_ino), (its.st_dev, its.st_ino));
        done.send(()).expect("told");
        holder.join().expect("the holder");
    }

    #[test]
    fn a_start_time_past_a_name_with_parentheses() {
        let stat = "7 (a) b) S 1 7 7 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 4242 1 2";
        assert_eq!(starttime(stat), Some(4242));
    }
}

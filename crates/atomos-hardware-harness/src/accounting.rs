// SPDX-License-Identifier: Apache-2.0

//! The machine's processes accounted for by the kernel's own files: the
//! processor time, the wakeups and the proportional memory, put into the
//! partitions a desktop comparison is read by -- the person's session, the
//! system, the kernel's threads (roadmap M22.353, measurement 0337).
//!
//! One reader for every desktop: nothing here asks a desktop about itself,
//! so that the same figures are read the same way on atomos and on GNOME.
//!
//! - **Processor time** of the session and the system: each control
//!   group's own account, `cpu.stat`'s `usage_usec` (cgroup v2), which
//!   counts every process the group held -- one that started and ended
//!   within a run among them -- and nothing from before the run. The
//!   kernel's threads, which sit in the root group, are counted from their
//!   `/proc/<pid>/stat` user and system time, in the kernel's clock ticks
//!   (`USER_HZ`, a hundred a second by the kernel's ABI).
//! - **Wakeups**: each thread's voluntary context switches
//!   (`/proc/<pid>/task/<tid>/status`), every one a sleep the thread went
//!   into and was woken from, counted by thread -- a thread is the same
//!   thread only with the same id and start -- so that a thread that ends
//!   takes only its own count with it, never another's.
//! - **Memory**: the proportional set size (`smaps_rollup`'s `Pss`), which
//!   shares each page among the processes that map it, so that the
//!   partitions' sums add up to the memory the processes use; the page
//!   cache is apart.
//!
//! **The partitions**, by each process's control group (the unified
//! hierarchy's line of `/proc/<pid>/cgroup`): a person's slice --
//! `/user.slice/user-<uid>.slice` for a user id from 1000 to 60513, the
//! range decision 0122 counts people in (systemd's rule,
//! `atomos_accounts::person::Rule::Systemd`) -- is the session; every other
//! group the system, a greeter's slice and root's logins among them; a
//! process the kernel marks as its thread (`PF_KTHREAD`) the kernel's. The
//! harness's own control group -- the transient unit it runs in -- is in
//! none: what measures is never measured.

use std::collections::BTreeMap;

use atomos_accounts::person;

use crate::machine::Machine;

/// The kernel's clock ticks a second as `/proc` counts them (`USER_HZ`).
pub const TICKS_PER_SECOND: u64 = 100;

/// The flag the kernel marks its own threads with (`PF_KTHREAD`).
pub const KERNEL_THREAD: u64 = 0x0020_0000;

/// Where the unified control group hierarchy is mounted.
pub const CGROUP: &str = "/sys/fs/cgroup";

/// The control group of people's slices.
pub const USERS: &str = "/user.slice";

/// Where a process is counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Partition {
    /// A person's session.
    Session,
    /// The system: its services, a greeter, root's logins.
    System,
    /// The kernel's own threads.
    Kernel,
}

impl Partition {
    /// Every partition, in the order a record writes them.
    pub const ALL: [Self; 3] = [Self::Session, Self::System, Self::Kernel];

    /// The word a measure's name begins with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::System => "system",
            Self::Kernel => "kernel",
        }
    }

    /// The partition of a process in control group `group` with the
    /// kernel's `flags`; none where `group` is `excluded`, the harness's
    /// own, or below it.
    #[must_use]
    pub fn of(group: &str, flags: u64, excluded: &str) -> Option<Self> {
        if flags & KERNEL_THREAD != 0 {
            Some(Self::Kernel)
        } else if within(group, excluded) {
            None
        } else if person_s(group) {
            Some(Self::Session)
        } else {
            Some(Self::System)
        }
    }
}

/// Whether `group` is `parent` or below it; nothing is below an empty
/// parent.
fn within(group: &str, parent: &str) -> bool {
    !parent.is_empty()
        && group
            .strip_prefix(parent)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Whether `group` is a person's slice or below one.
#[must_use]
pub fn person_s(group: &str) -> bool {
    group
        .strip_prefix(USERS)
        .and_then(|rest| rest.strip_prefix("/user-"))
        .and_then(|rest| rest.split_once(".slice").map(|(user, _)| user))
        .and_then(|user| user.parse::<u32>().ok())
        .is_some_and(|user| person::Rule::Systemd.counts(user))
}

/// What `/proc/<pid>/stat` -- or a thread's -- says, of what is accounted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    /// The kernel's flags (`PF_*`).
    pub flags: u64,
    /// User and system time, in clock ticks: every thread's of a process,
    /// the ended ones' too.
    pub ticks: u64,
    /// When it started, in clock ticks after the boot: with the id, what
    /// tells a process or thread from a later one given the same id.
    pub started: u64,
    /// The major page faults it took -- each a page read from storage,
    /// where a minor one found it in the page cache --: every thread's of
    /// a process, its reaped children's not.
    pub major_faults: u64,
}

/// `text`, a `/proc/<pid>/stat` line, read: none where it does not read as
/// the kernel writes one. The program's name, in parentheses, may hold
/// spaces and parentheses itself, so the fields are counted from the last
/// `)`.
#[must_use]
pub fn stat(text: &str) -> Option<Stat> {
    let (_, after) = text.rsplit_once(')')?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    // Field 3 of proc(5), the state, is the first after the name.
    let field = |number: usize| -> Option<u64> { fields.get(number - 3)?.parse().ok() };
    Some(Stat {
        flags: field(9)?,
        ticks: field(14)?.saturating_add(field(15)?),
        started: field(22)?,
        major_faults: field(12)?,
    })
}

/// The value of the line `key:` of a `/proc` status-like `text`, a whole
/// number with an optional unit after it (`Pss:   1234 kB`), or of a
/// `cpu.stat`-like line `key value`.
#[must_use]
pub fn keyed(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let (name, value) = line
            .split_once(':')
            .or_else(|| line.split_once(char::is_whitespace))?;
        if name.trim() != key {
            return None;
        }
        value.split_whitespace().next()?.parse().ok()
    })
}

/// The unified hierarchy's group of a `/proc/<pid>/cgroup` `text`: the path
/// of its `0::` line.
#[must_use]
pub fn group(text: &str) -> Option<&str> {
    text.lines().find_map(|line| line.strip_prefix("0::"))
}

/// One process, as a snapshot found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    /// Where it is counted.
    pub partition: Partition,
    /// Its name (`comm`), as the kernel keeps it.
    pub name: String,
    /// When it started, in clock ticks after the boot.
    pub started: u64,
    /// Its processor time so far, in clock ticks.
    pub ticks: u64,
    /// Its threads, by id: each one's start and voluntary context switches.
    pub threads: BTreeMap<u32, (u64, u64)>,
    /// Its proportional set size, in bytes; none for the kernel's threads,
    /// which map nothing, and where it could not be read.
    pub pss: Option<u64>,
}

/// Every process of a machine at one moment, by its id, and the processor
/// time of its control groups.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Snapshot {
    /// The processes.
    pub processes: BTreeMap<u32, Process>,
    /// Each control group's processor time, in microseconds, by its path:
    /// the top-level groups -- [`USERS`] whole among them -- and the
    /// children of [`USERS`].
    pub groups: BTreeMap<String, u64>,
}

/// The harness's own control group, from `/proc/self/cgroup`; empty where
/// it cannot be read, which excludes nothing.
#[must_use]
pub fn own_group(machine: &Machine) -> String {
    machine
        .text("/proc/self/cgroup")
        .ok()
        .and_then(|text| group(&text).map(str::to_owned))
        .unwrap_or_default()
}

/// The threads of process `pid`, by id: each one's start and voluntary
/// context switches; a thread that ends while it is read is not among
/// them.
fn threads(machine: &Machine, pid: u32) -> BTreeMap<u32, (u64, u64)> {
    let tasks = format!("/proc/{pid}/task");
    machine
        .names(&tasks)
        .iter()
        .filter_map(|name| {
            let tid = name.parse::<u32>().ok()?;
            let started = stat(&machine.text(&format!("{tasks}/{tid}/stat")).ok()?)?.started;
            let status = machine.text(&format!("{tasks}/{tid}/status")).ok()?;
            Some((tid, (started, keyed(&status, "voluntary_ctxt_switches")?)))
        })
        .collect()
}

/// Process `pid` of `machine`, where it is there, can be read and is in a
/// partition: a process that ends while it is read is not.
fn process(machine: &Machine, pid: u32, excluded: &str) -> Option<Process> {
    let stat = stat(&machine.text(&format!("/proc/{pid}/stat")).ok()?)?;
    let cgroup = machine.text(&format!("/proc/{pid}/cgroup")).ok()?;
    let partition = Partition::of(group(&cgroup)?, stat.flags, excluded)?;
    let name = machine
        .text(&format!("/proc/{pid}/comm"))
        .map_or_default(|name| name.trim_end().to_owned());
    let pss = (partition != Partition::Kernel)
        .then(|| machine.text(&format!("/proc/{pid}/smaps_rollup")).ok())
        .flatten()
        .and_then(|rollup| keyed(&rollup, "Pss"))
        .map(|kib| kib.saturating_mul(1024));
    Some(Process {
        partition,
        name,
        started: stat.started,
        ticks: stat.ticks,
        threads: threads(machine, pid),
        pss,
    })
}

/// The processor time of each control group of `machine` that a partition
/// sums -- every top-level group, [`USERS`] whole among them, and each
/// child of [`USERS`], whose people's slices are the session -- with
/// `excluded`'s own, so that it is taken out of the system's.
fn groups(machine: &Machine, excluded: &str) -> BTreeMap<String, u64> {
    let usage = |path: &str| {
        machine
            .text(&format!("{CGROUP}{path}/cpu.stat"))
            .ok()
            .and_then(|text| keyed(&text, "usage_usec"))
    };
    let children = machine
        .names(&format!("{CGROUP}{USERS}"))
        .into_iter()
        .map(|child| format!("{USERS}/{child}"));
    let mut found = BTreeMap::new();
    for path in machine
        .names(CGROUP)
        .into_iter()
        .map(|name| format!("/{name}"))
        .chain(children)
    {
        if let Some(microseconds) = usage(&path) {
            found.insert(path, microseconds);
        }
    }
    if !excluded.is_empty()
        && let Some(microseconds) = usage(excluded)
    {
        found.insert(excluded.to_owned(), microseconds);
    }
    found
}

impl Snapshot {
    /// Every process of `machine` now but those of control group
    /// `excluded`, and the processor time of its control groups.
    #[must_use]
    pub fn of(machine: &Machine, excluded: &str) -> Self {
        let processes = machine
            .names("/proc")
            .iter()
            .filter_map(|name| name.parse::<u32>().ok())
            .filter_map(|pid| Some((pid, process(machine, pid, excluded)?)))
            .collect();
        Self {
            processes,
            groups: groups(machine, excluded),
        }
    }
}

/// What one process did between two snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spent {
    /// Its id.
    pub pid: u32,
    /// Where it is counted.
    pub partition: Partition,
    /// Its name.
    pub name: String,
    /// Processor time, in milliseconds.
    pub milliseconds: u64,
    /// Wakeups.
    pub wakeups: u64,
    /// Its proportional set size at the end, in bytes.
    pub pss: Option<u64>,
}

/// The voluntary context switches `after`'s threads made since `before`:
/// each thread's difference where `before` holds the same thread -- the
/// same id, started at the same tick -- and all it made where it started
/// since.
fn woken(before: Option<&BTreeMap<u32, (u64, u64)>>, after: &BTreeMap<u32, (u64, u64)>) -> u64 {
    after
        .iter()
        .map(|(tid, &(started, switches))| {
            let earlier = before
                .and_then(|threads| threads.get(tid))
                .filter(|(was, _)| *was == started)
                .map_or(0, |&(_, switches)| switches);
            switches.saturating_sub(earlier)
        })
        .fold(0, u64::saturating_add)
}

/// What each process of `after` did since `before`: the difference where
/// `before` holds the same process -- the same id, started at the same
/// tick -- and all it did where it started since. A process that ended in
/// between is in neither: its processor time is its control group's
/// ([`processor_time`]).
#[must_use]
pub fn spent(before: &Snapshot, after: &Snapshot) -> Vec<Spent> {
    after
        .processes
        .iter()
        .map(|(&pid, later)| {
            let earlier = before
                .processes
                .get(&pid)
                .filter(|earlier| earlier.started == later.started);
            let ticks = earlier.map_or(0, |earlier| earlier.ticks);
            Spent {
                pid,
                partition: later.partition,
                name: later.name.clone(),
                milliseconds: later.ticks.saturating_sub(ticks).saturating_mul(1_000)
                    / TICKS_PER_SECOND,
                wakeups: woken(earlier.map(|earlier| &earlier.threads), &later.threads),
                pss: later.pss,
            }
        })
        .collect()
}

/// The processor time `partition` spent from `before` to `after`, in
/// milliseconds: the session's by its people's slices' own accounts; the
/// system's by every top-level group's, less the people's slices and the
/// harness's own group, `excluded` -- so that a slice that began and ended
/// within the run, a login's of root, is in its parent's account still --
/// and the kernel's threads' by their own; none where the machine has no
/// control group's account to read.
#[must_use]
pub fn processor_time(
    (before, after): (&Snapshot, &Snapshot),
    spent: &[Spent],
    partition: Partition,
    excluded: &str,
) -> Option<u64> {
    if partition == Partition::Kernel {
        return Some(
            spent
                .iter()
                .filter(|process| process.partition == Partition::Kernel)
                .fold(0, |sum, process| sum.saturating_add(process.milliseconds)),
        );
    }
    if after.groups.is_empty() {
        return None;
    }
    let grown = |path: &str| {
        let later = after.groups.get(path).copied().unwrap_or(0);
        later.saturating_sub(before.groups.get(path).copied().unwrap_or(0))
    };
    let sum = |paths: &mut dyn Iterator<Item = &String>| {
        paths.fold(0_u64, |sum, path| sum.saturating_add(grown(path)))
    };
    let people = sum(&mut after.groups.keys().filter(|path| person_s(path)));
    let microseconds = if partition == Partition::Session {
        people
    } else {
        let top = sum(&mut after
            .groups
            .keys()
            .filter(|path| path.rfind('/') == Some(0)));
        let own = if after.groups.contains_key(excluded) {
            grown(excluded)
        } else {
            0
        };
        top.saturating_sub(people).saturating_sub(own)
    };
    Some(microseconds / 1_000)
}

/// A partition's sums of what its processes did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Sums {
    /// Wakeups.
    pub wakeups: u64,
    /// Proportional set size, in bytes.
    pub pss: u64,
    /// Processes.
    pub processes: u64,
}

/// `spent`'s sums in `partition`.
#[must_use]
pub fn summed(spent: &[Spent], partition: Partition) -> Sums {
    spent
        .iter()
        .filter(|process| process.partition == partition)
        .fold(Sums::default(), |sums, process| Sums {
            wakeups: sums.wakeups.saturating_add(process.wakeups),
            pss: sums.pss.saturating_add(process.pss.unwrap_or(0)),
            processes: sums.processes + 1,
        })
}

/// The `count` processes of `spent` that rank first by `key`, largest
/// first, ties by id: what a record names as the largest.
#[must_use]
pub fn largest(spent: &[Spent], count: usize, key: impl Fn(&Spent) -> u64) -> Vec<&Spent> {
    let mut ranked: Vec<&Spent> = spent.iter().filter(|process| key(process) > 0).collect();
    ranked.sort_by(|a, b| key(b).cmp(&key(a)).then(a.pid.cmp(&b.pid)));
    ranked.truncate(count);
    ranked
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        KERNEL_THREAD, Partition, Snapshot, group, keyed, largest, own_group, person_s,
        processor_time, spent, stat, summed,
    };
    use crate::machine::Machine;

    /// A stat line as the kernel writes one, with its user and system
    /// times, its flags and its start; the children's times are there and
    /// not counted.
    fn line(name: &str, flags: u64, (user, system): (u64, u64), started: u64) -> String {
        format!(
            "1234 ({name}) S 1 1234 1234 0 -1 {flags} 120 0 3 0 {user} {system} 777 888 20 0 4 0 {started} 223453184 2964 18446744073709551615 1 1 0 0 0 0 0 4096 81920 0 0 0 17 3 0 0 0 0 0\n"
        )
    }

    #[test]
    fn a_stat_line_gives_flags_its_own_times_and_the_start_whatever_the_name_holds() {
        let read = stat(&line("gnome-shell", 0x0040_0100, (700, 300), 1_812)).expect("read");
        assert_eq!(read.flags, 0x0040_0100);
        assert_eq!(
            read.ticks, 1_000,
            "the reaped children's 777 and 888 are not its own"
        );
        assert_eq!(read.started, 1_812);
        assert_eq!(
            read.major_faults, 3,
            "the reaped children's major faults, 0, are not its own"
        );
        // A name with spaces and parentheses: the fields begin after the
        // last parenthesis.
        let odd = stat(&line("a) (b c", 0, (1, 2), 9)).expect("read");
        assert_eq!((odd.ticks, odd.started), (3, 9));
        assert_eq!(stat("1234 (cut short) S 1"), None);
        assert_eq!(stat("no parenthesis at all"), None);
    }

    #[test]
    fn a_keyed_line_is_found_by_its_whole_key_with_a_colon_or_a_space() {
        let status = "Name:\tbash\nnonvoluntary_ctxt_switches:\t7\nvoluntary_ctxt_switches:\t42\n";
        assert_eq!(keyed(status, "voluntary_ctxt_switches"), Some(42));
        assert_eq!(keyed(status, "nonvoluntary_ctxt_switches"), Some(7));
        assert_eq!(keyed("Rss: 9 kB\nPss:   1234 kB\n", "Pss"), Some(1_234));
        assert_eq!(keyed("Pss_Anon: 5 kB\n", "Pss"), None);
        assert_eq!(keyed("Pss: many kB\n", "Pss"), None);
        assert_eq!(
            keyed("usage_usec 917\nuser_usec 500\n", "usage_usec"),
            Some(917)
        );
        assert_eq!(keyed("usage_usec\n", "usage_usec"), None);
    }

    #[test]
    fn a_process_is_partitioned_by_a_person_s_slice_and_the_kernel_s_flag() {
        let own = "/system.slice/run-u7.service";
        assert_eq!(
            Partition::of("/user.slice/user-1000.slice/session-2.scope", 0, own),
            Some(Partition::Session)
        );
        assert_eq!(
            Partition::of("/user.slice/user-60513.slice", 0, own),
            Some(Partition::Session)
        );
        // A greeter's slice and root's logins are the system's.
        for system in [
            "/user.slice/user-120.slice/session-c1.scope",
            "/user.slice/user-0.slice/session-9.scope",
            "/user.slice/user-60514.slice",
            // `nobody`'s: no person by systemd's rule (decision 0122).
            "/user.slice/user-65534.slice",
            "/user.slice/user-x.slice",
            "/user.slice",
            "/system.slice/systemd-journald.service",
            "/init.scope",
        ] {
            assert_eq!(
                Partition::of(system, 0, own),
                Some(Partition::System),
                "{system}"
            );
        }
        // A kernel thread sits in the root group: its flag decides.
        assert_eq!(
            Partition::of("/", KERNEL_THREAD, own),
            Some(Partition::Kernel)
        );
        // The harness's own unit, and anything below it, is in none; a
        // sibling whose name begins alike is not below it.
        assert_eq!(Partition::of(own, 0, own), None);
        assert_eq!(
            Partition::of("/system.slice/run-u7.service/child", 0, own),
            None
        );
        assert_eq!(
            Partition::of("/system.slice/run-u7.service2", 0, own),
            Some(Partition::System)
        );
        assert_eq!(Partition::of(own, 0, ""), Some(Partition::System));
        assert!(person_s("/user.slice/user-1000.slice"));
        assert_eq!(
            Partition::ALL.map(Partition::word),
            ["session", "system", "kernel"]
        );
    }

    #[test]
    fn the_unified_group_is_the_zero_line_s_path() {
        assert_eq!(
            group("0::/user.slice/user-1000.slice\n"),
            Some("/user.slice/user-1000.slice")
        );
        assert_eq!(
            group("1:name=systemd:/\n0::/init.scope\n"),
            Some("/init.scope")
        );
        assert_eq!(group("1:name=systemd:/\n"), None);
    }

    /// Lays out process `pid` under `machine` as `/proc` shows it: its
    /// threads each `(tid, start, switches)`.
    fn lay(
        machine: &Machine,
        pid: u32,
        (name, cgroup, flags): (&str, &str, u64),
        (ticks, started): (u64, u64),
        threads: &[(u32, u64, u64)],
        pss_kib: Option<u64>,
    ) {
        let base = format!("/proc/{pid}");
        let _ = std::fs::remove_dir_all(machine.path(&format!("{base}/task")));
        std::fs::create_dir_all(machine.path(&base)).expect("laid out");
        machine
            .write(
                &format!("{base}/stat"),
                &line(name, flags, (ticks, 0), started),
            )
            .expect("written");
        machine
            .write(&format!("{base}/cgroup"), &format!("0::{cgroup}\n"))
            .expect("written");
        machine
            .write(&format!("{base}/comm"), &format!("{name}\n"))
            .expect("written");
        let rollup = format!("{base}/smaps_rollup");
        match pss_kib {
            Some(kib) => machine
                .write(&rollup, &format!("Rss: 1 kB\nPss: {kib} kB\n"))
                .expect("written"),
            // A process that maps nothing readable, as a later process
            // given the same id may.
            None => {
                let _ = std::fs::remove_file(machine.path(&rollup));
            }
        }
        for &(tid, start, switches) in threads {
            let task = format!("{base}/task/{tid}");
            std::fs::create_dir_all(machine.path(&task)).expect("laid out");
            machine
                .write(&format!("{task}/stat"), &line(name, flags, (0, 0), start))
                .expect("written");
            machine
                .write(
                    &format!("{task}/status"),
                    &format!(
                        "voluntary_ctxt_switches:\t{switches}\nnonvoluntary_ctxt_switches:\t99\n"
                    ),
                )
                .expect("written");
        }
    }

    /// Writes the control groups' processor time, in microseconds.
    fn account(machine: &Machine, groups: &[(&str, u64)]) {
        for (path, microseconds) in groups {
            let directory = format!("/sys/fs/cgroup{path}");
            std::fs::create_dir_all(machine.path(&directory)).expect("laid out");
            machine
                .write(
                    &format!("{directory}/cpu.stat"),
                    &format!("usage_usec {microseconds}\nuser_usec 1\nsystem_usec 1\n"),
                )
                .expect("written");
        }
    }

    const HARNESS: &str = "/system.slice/atomos-hardware-harness-7.service";
    const SESSION: &str = "/user.slice/user-1000.slice/session-2.scope";
    const PERSON: &str = "/user.slice/user-1000.slice";
    const GREETER: &str = "/user.slice/user-120.slice";
    const ROOT_LOGIN: &str = "/user.slice/user-0.slice";

    /// The machine at a run's start: a person's session, a greeter, the
    /// system's services, the kernel's thread and the harness.
    fn at_the_start(machine: &Machine) {
        account(
            machine,
            &[
                ("/user.slice", 1_100_000),
                (PERSON, 1_000_000),
                (GREETER, 50_000),
                (ROOT_LOGIN, 50_000),
                ("/system.slice", 400_000),
                ("/init.scope", 10_000),
                (HARNESS, 300_000),
            ],
        );
        // cgroup.procs is a file of the root: no group of it.
        machine
            .write("/sys/fs/cgroup/cgroup.procs", "1\n")
            .expect("written");
        lay(
            machine,
            2_000,
            ("gnome-shell", SESSION, 0),
            (500, 10),
            &[(2_000, 10, 100), (2_001, 11, 20_000)],
            Some(200_000),
        );
        lay(
            machine,
            300,
            ("journald", "/system.slice/j.service", 0),
            (50, 5),
            &[(300, 5, 7)],
            Some(9_000),
        );
        lay(
            machine,
            2,
            ("kthreadd", "/", KERNEL_THREAD),
            (1, 0),
            &[(2, 0, 3)],
            None,
        );
        lay(
            machine,
            900,
            ("harness", HARNESS, 0),
            (10, 20),
            &[(900, 20, 1)],
            Some(5_000),
        );
        // A process whose id was taken by another since: counted whole.
        lay(
            machine,
            2_100,
            ("helper", SESSION, 0),
            (40, 30),
            &[(2_100, 30, 2)],
            Some(1_000),
        );
    }

    /// The machine at the run's end.
    fn at_the_end(machine: &Machine) {
        account(
            machine,
            &[
                ("/user.slice", 1_600_000),
                (PERSON, 1_420_000),
                (GREETER, 60_000),
                ("/system.slice", 900_000),
                ("/init.scope", 15_000),
                (HARNESS, 700_000),
            ],
        );
        // Root's login used 70 ms more and ended: its slice is gone, its
        // time in its parent's account.
        std::fs::remove_dir_all(machine.path(&format!("/sys/fs/cgroup{ROOT_LOGIN}")))
            .expect("removed");
        // The worker thread of 20,000 switches ended, and a new one began:
        // the main thread's 30 more and the new one's 500 are counted, the
        // ended thread's count is not taken from them.
        lay(
            machine,
            2_000,
            ("gnome-shell", SESSION, 0),
            (530, 10),
            &[(2_000, 10, 130), (2_002, 40, 500)],
            Some(210_000),
        );
        lay(
            machine,
            300,
            ("journald", "/system.slice/j.service", 0),
            (51, 5),
            &[(300, 5, 9)],
            Some(9_000),
        );
        lay(
            machine,
            2,
            ("kthreadd", "/", KERNEL_THREAD),
            (3, 0),
            &[(2, 0, 8)],
            None,
        );
        lay(
            machine,
            2_100,
            ("other", SESSION, 0),
            (12, 31),
            &[(2_100, 31, 4)],
            None,
        );
    }

    #[test]
    fn a_run_is_accounted_by_partition_with_the_harness_left_out() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/proc/self")).expect("laid out");
        machine
            .write("/proc/self/cgroup", &format!("0::{HARNESS}\n"))
            .expect("written");
        at_the_start(&machine);
        let excluded = own_group(&machine);
        assert_eq!(excluded, HARNESS);
        let before = Snapshot::of(&machine, &excluded);
        assert_eq!(before.processes.len(), 4, "{before:?}");
        assert_eq!(before.groups.len(), 7, "{:?}", before.groups);
        at_the_end(&machine);
        let after = Snapshot::of(&machine, &excluded);
        let spent = spent(&before, &after);
        let session_sums = summed(&spent, Partition::Session);
        assert_eq!(session_sums.wakeups, 534);
        assert_eq!(session_sums.pss, 210_000 * 1024);
        assert_eq!(session_sums.processes, 2);
        assert_eq!(summed(&spent, Partition::System).wakeups, 2);
        assert_eq!(summed(&spent, Partition::Kernel).pss, 0);
        // The person's slice grew by 420 ms. The top-level groups grew by
        // 500 ms (user.slice: the person's 420, the greeter's 10 and the
        // ended login's 70), 500 ms and 5 ms; less the person's 420 and the
        // harness's 400 ms, the system spent 185 ms.
        let pair = (&before, &after);
        assert_eq!(
            processor_time(pair, &spent, Partition::Session, &excluded),
            Some(420)
        );
        assert_eq!(
            processor_time(pair, &spent, Partition::System, &excluded),
            Some(185)
        );
        assert_eq!(
            processor_time(pair, &spent, Partition::Kernel, &excluded),
            Some(20)
        );
        let names: Vec<&str> = largest(&spent, 2, |process| process.pss.unwrap_or(0))
            .iter()
            .map(|process| process.name.as_str())
            .collect();
        assert_eq!(names, ["gnome-shell", "journald"]);
        // A machine with no control group's account has none to give.
        let none = Snapshot::default();
        assert_eq!(
            processor_time((&none, &none), &spent, Partition::System, &excluded),
            None
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever the counts, a partition's sums are the sums of its
        /// processes', and no process is counted in two partitions.
        #[test]
        fn the_partitions_sums_add_up_to_the_whole(
            counts in proptest::collection::vec((0_usize..3, 0_u64..1_000_000), 0..40)
        ) {
            let spent: Vec<super::Spent> = counts
                .iter()
                .zip(0_u32..)
                .map(|(&(partition, wakeups), pid)| super::Spent {
                    pid,
                    partition: Partition::ALL[partition],
                    name: String::new(),
                    milliseconds: 0,
                    wakeups,
                    pss: Some(wakeups),
                })
                .collect();
            let total: u64 = Partition::ALL.iter().map(|&p| summed(&spent, p).wakeups).sum();
            prop_assert_eq!(total, counts.iter().map(|count| count.1).sum::<u64>());
            let processes: u64 = Partition::ALL.iter().map(|&p| summed(&spent, p).processes).sum();
            prop_assert_eq!(processes, u64::try_from(counts.len()).expect("small"));
        }
    }
}

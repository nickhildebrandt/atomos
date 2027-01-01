// SPDX-License-Identifier: Apache-2.0

//! `idle-memory`: what the desktop holds at rest, by the owner's measure --
//! at most what GNOME on Debian 13 holds after its login (the owner,
//! 2026-12-22; roadmap M22.424, of M22.32; measurement 0389).
//!
//! The measure, the same on every machine and for GNOME's: the
//! proportional set size of every process of the machine -- the person's
//! session's and the system's --, each process's `smaps_rollup` read
//! ([`read`]), once the session has rested [`SECONDS`] after its compositor
//! started. A page several processes map is shared out among them, so the
//! sum counts each page once; what the page cache holds that no process
//! maps is in no process's figure. Said beside it: the whole page cache
//! (`Cached` less shared memory, its mapped part inside the processes'
//! figures too), the kernel's own allocations, and what the machine has in
//! use as `free` says it (`MemTotal` less `MemAvailable`). The measuring's
//! own processes are taken out of the sum and said apart ([`measuring`]).
//!
//! No bound holds the figure here: the bound is GNOME's on the same
//! machine, measured the same way, and the claim's machine -- the test
//! laptop -- has not run GNOME yet, so the claim is recorded for the
//! trend, as `power` is (SP-20). The desktop's QEMU test holds the same
//! figure, accounted by the same [`account`] and [`measuring`], to GNOME's
//! on its own machine (measurement 0389).
//!
//! The owner's measure is of a desktop just logged in to with no app open,
//! as GNOME's login opens none; the session's stand-in for the dock opens
//! ten (decision 0239), and the reading without them is the coordinator's
//! choice, which the owner is asked (roadmap M22.424). The claim reads the
//! machine as it finds it, so it says which apps ran in a login by their
//! units ([`app`]): its figure is the owner's measure only where none ran,
//! the session was logged in to afresh and the apps it opened were stopped,
//! as M22.424 asks of the laptop's run -- the compositor's age says how
//! long the desktop had run before it was read.
//!
//! Its readers of `/proc/<pid>/{smaps_rollup,cgroup,comm,stat}` are the
//! harness's own until the one hardware and resource library (roadmap
//! M24.40, D-20261223-0327) reads processes; they are folded into it then.

use std::time::Duration;

use atomos_quantity_notation::{Memory, Notation};

use crate::command::Settings;
use crate::machine::Machine;
use crate::pace::{Pace, Wall};
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;

/// The claim's word.
pub const CLAIM: &str = "idle-memory";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 3] = ["M22.424", "M22.32", "0263"];

/// How long the session rests, from its compositor's start, before it is
/// read, where no other number of seconds is given: the owner's five
/// minutes, by which a session's start has settled -- GNOME's search
/// miners and its software centre's first look are past.
pub const SECONDS: u32 = 300;

/// How many processes the record names, the largest first.
pub const LARGEST: usize = 10;

/// The kernel's setting of transparent huge pages: `always`, `madvise` or
/// `never`, the one in force bracketed.
pub const HUGE_PAGES: &str = "/sys/kernel/mm/transparent_hugepage/enabled";

/// The kernel's clock ticks a second in `/proc/<pid>/stat`: `USER_HZ`,
/// which the kernel's interface to programs fixes at 100 on every
/// architecture atomos runs on, whatever its own tick.
const TICKS: u64 = 100;

atomos_error::error! {
    /// Why a process's `smaps_rollup` did not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A line of a field the claim reads holds no size in kibibytes.
        #[error("line {line}: {field} holds no size in kB")]
        Malformed {
            /// The line, counting from one.
            line: usize,
            /// Its field.
            field: String,
        },
    }
}

/// What a process holds, in KiB, as its `smaps_rollup` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rollup {
    /// `Pss`: its proportional set size, every page it maps shared out
    /// among the processes that map it.
    pub proportional: u64,
    /// `Pss_Anon`: of it, its anonymous memory -- its heaps and stacks.
    pub anonymous: u64,
    /// `Pss_File`: of it, the files it maps -- its program and libraries.
    pub file: u64,
    /// `Pss_Shmem`: of it, the shared memory it maps.
    pub shared: u64,
    /// `AnonHugePages`: its anonymous memory resident in transparent huge
    /// pages -- a resident, not a proportional, size: such pages are its
    /// own --, which the kernel faults in or collapses whole, 2 MiB at a
    /// time, whether every 4 KiB of them was touched or not.
    pub huge: u64,
}

/// A process's `smaps_rollup` read: what it holds; none where the text
/// holds no `Pss` line, as a kernel thread's, which maps nothing.
///
/// # Errors
///
/// [`Error::Malformed`] where a field's line holds no size in kibibytes.
pub fn read(text: &str) -> Result<Option<Rollup>, Error> {
    let mut rollup = Rollup::default();
    let mut proportional = None;
    for (index, line) in text.lines().enumerate() {
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        let slot = match field {
            "Pss" => proportional.insert(0),
            "Pss_Anon" => &mut rollup.anonymous,
            "Pss_File" => &mut rollup.file,
            "Pss_Shmem" => &mut rollup.shared,
            "AnonHugePages" => &mut rollup.huge,
            _ => continue,
        };
        *slot = value
            .trim()
            .strip_suffix(" kB")
            .and_then(|kib| kib.trim().parse().ok())
            .ok_or_else(|| Error::Malformed {
                line: index + 1,
                field: field.to_owned(),
            })?;
    }
    Ok(proportional.map(|proportional| Rollup {
        proportional,
        ..rollup
    }))
}

/// A process as the claim counts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    /// Its number.
    pub pid: u32,
    /// Its name, as the kernel cuts it to 15 bytes.
    pub name: String,
    /// Its control group, from the hierarchy's root: its unit's or its
    /// login's scope.
    pub cgroup: String,
    /// What it holds.
    pub rollup: Rollup,
}

/// Where a process is counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The logins' -- under `user.slice`: the person's session, its
    /// compositor and its services, and any other login.
    Session,
    /// The machine's own: its services under `system.slice`, the service
    /// manager and everything else outside the logins.
    System,
    /// The measuring's own: the harness, or a test's reading login and its
    /// daemon, taken out of the sum.
    Measuring,
}

/// The control group the logins are under.
const LOGINS: &str = "/user.slice";

/// The control groups whose processes are the measuring's own, by prefix:
/// root's logins and root's own service manager -- the account the
/// harness's controller and a test's readout reach the machine by -- and
/// the test images' slice, where the test daemon runs, which no other
/// image carries.
pub const MEASURING: [&str; 2] = [
    "/user.slice/user-0.slice/",
    "/atomos.slice/atomos-test.slice/",
];

/// Whether `process` is the measuring's own: in a control group of
/// [`MEASURING`], or in `own`, the reading program's own control group
/// where it has one -- the harness's unit.
#[must_use]
pub fn measuring(process: &Process, own: Option<&str>) -> bool {
    MEASURING
        .iter()
        .any(|prefix| process.cgroup.starts_with(prefix))
        || own.is_some_and(|own| process.cgroup == own)
}

/// What the machine's processes hold, accounted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Every process's proportional set size but the measuring's, in KiB:
    /// the figure judged.
    pub held: u64,
    /// Of it, the logins', in KiB.
    pub session: u64,
    /// Of it, the system's, in KiB.
    pub system: u64,
    /// The measuring's own, apart, in KiB.
    pub measuring: u64,
    /// Of [`Account::held`]'s processes, the anonymous memory resident in
    /// transparent huge pages, in KiB ([`Rollup::huge`]).
    pub huge: u64,
    /// How many processes were counted in [`Account::held`].
    pub processes: usize,
    /// The [`LARGEST`] largest of them, the largest first; of equal size,
    /// by their number.
    pub largest: Vec<Process>,
    /// The apps that ran in a login, by their units ([`app`]), sorted,
    /// each once: the owner's measure is of the desktop with none.
    pub apps: Vec<String>,
}

/// The app unit `cgroup` is in, where it is one of a login: its last
/// control group named as the service manager names an app's unit --
/// `app-<id>.service`, or `app-<launcher>-<id>-<n>.scope` for one a
/// launcher started (systemd's desktop environment integration) -- under
/// the logins' `/user.slice`. The slice the units are in, `app.slice`,
/// is none.
#[must_use]
pub fn app(cgroup: &str) -> Option<&str> {
    cgroup
        .strip_prefix(LOGINS)
        .filter(|rest| rest.starts_with('/'))?
        .split('/')
        .rev()
        .find(|group| {
            // A unit's kind is its name's suffix, spelled as the service
            // manager spells it.
            group.starts_with("app-")
                && std::path::Path::new(group)
                    .extension()
                    .is_some_and(|kind| kind == "service" || kind == "scope")
        })
}

/// `processes` accounted, each in its part: under `user.slice` the
/// session's, elsewhere the system's, and those `measuring` names apart.
#[must_use]
pub fn account(processes: &[Process], measuring: impl Fn(&Process) -> bool) -> Account {
    let mut account = Account {
        held: 0,
        session: 0,
        system: 0,
        measuring: 0,
        huge: 0,
        processes: 0,
        largest: Vec::new(),
        apps: Vec::new(),
    };
    let mut held: Vec<&Process> = Vec::new();
    for process in processes {
        let pss = process.rollup.proportional;
        match part(process, &measuring) {
            Part::Measuring => {
                account.measuring += pss;
                continue;
            }
            Part::Session => {
                account.session += pss;
                account.apps.extend(app(&process.cgroup).map(str::to_owned));
            }
            Part::System => account.system += pss,
        }
        account.held += pss;
        account.huge += process.rollup.huge;
        held.push(process);
    }
    account.processes = held.len();
    held.sort_by(|a, b| {
        b.rollup
            .proportional
            .cmp(&a.rollup.proportional)
            .then(a.pid.cmp(&b.pid))
    });
    account.largest = held.into_iter().take(LARGEST).cloned().collect();
    account.apps.sort();
    account.apps.dedup();
    account
}

/// What the record says of `apps` ([`Account::apps`]).
#[must_use]
pub fn apps_said(apps: &[String]) -> String {
    if apps.is_empty() {
        "no app ran in a login: the desktop alone, as the owner's measure asks".to_owned()
    } else {
        format!(
            "{} apps ran in a login, which the owner's measure is without: {}",
            apps.len(),
            apps.join(", ")
        )
    }
}

/// The part `process` is counted in.
#[must_use]
pub fn part(process: &Process, measuring: impl Fn(&Process) -> bool) -> Part {
    if measuring(process) {
        Part::Measuring
    } else if process.cgroup == LOGINS || process.cgroup.starts_with(&format!("{LOGINS}/")) {
        Part::Session
    } else {
        Part::System
    }
}

/// `kib` as a person reads memory, by the one writer of a quantity
/// (CONTRIBUTING §5d rule 55): in binary units, rounded to the nearest.
#[must_use]
pub fn held(kib: u64) -> String {
    Memory(kib.saturating_mul(1024)).written(&Notation::ENGLISH)
}

/// The line the record says of `process`.
#[must_use]
pub fn said(process: &Process) -> String {
    let rollup = process.rollup;
    format!(
        "{} {}: {} ({} anonymous, {} of files, {} shared; {} resident in huge pages) in {}",
        process.pid,
        process.name,
        held(rollup.proportional),
        held(rollup.anonymous),
        held(rollup.file),
        held(rollup.shared),
        held(rollup.huge),
        process.cgroup
    )
}

/// The name said of a process whose `comm` did not read.
pub const UNNAMED: &str = "(name unread)";

/// Every process of `machine` that maps memory, read from its files; a
/// process that ends while it is read -- its `smaps_rollup` or its
/// `cgroup` gone -- is not among them. Its name and its control group are
/// read whatever bytes they hold: a process names itself as it likes
/// (`PR_SET_NAME`) and a control group delegated to a person is named by
/// them, and neither takes a process's memory out of the sum; a name that
/// does not read is said as [`UNNAMED`].
#[must_use]
pub fn processes(machine: &Machine) -> Vec<Process> {
    machine
        .names("/proc")
        .iter()
        .filter_map(|name| name.parse::<u32>().ok())
        .filter_map(|pid| {
            let file = |name: &str| machine.lossy_text(&format!("/proc/{pid}/{name}")).ok();
            let rollup = read(&file("smaps_rollup")?).ok()??;
            Some(Process {
                pid,
                name: file("comm").map_or_else(
                    || UNNAMED.to_owned(),
                    |name| name.trim_end_matches('\n').to_owned(),
                ),
                cgroup: cgroup(&file("cgroup")?)?,
                rollup,
            })
        })
        .collect()
}

/// The unified hierarchy's control group in a process's `cgroup` file:
/// its line `0::<path>`.
fn cgroup(text: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::to_owned)
}

/// How long the process `pid` has run, in seconds: the machine's uptime
/// less its start, in the kernel's clock ticks since the boot
/// (`/proc/<pid>/stat`'s 22nd field, after the name in parentheses, which
/// may hold spaces).
fn age(machine: &Machine, pid: u32) -> Option<u64> {
    // The uptime's whole seconds, before its decimal point.
    let up = machine.text("/proc/uptime").ok()?;
    let up: u64 = up.split(['.', ' ']).next()?.parse().ok()?;
    let stat = machine.text(&format!("/proc/{pid}/stat")).ok()?;
    let (_, after) = stat.rsplit_once(')')?;
    let started: u64 = after.split_whitespace().nth(19)?.parse().ok()?;
    Some(up.saturating_sub(started / TICKS))
}

/// A value of the machine's `/proc/meminfo`, in KiB.
fn meminfo(text: &str, field: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix(&format!("{field}:")))
        .and_then(|value| value.split_whitespace().next()?.parse().ok())
}

/// The machine's own account of its memory, in bytes, beside the
/// processes' figure: in use as `free` says it (`MemTotal` less
/// `MemAvailable`), the page cache less shared memory, and the kernel's own
/// allocations; none where `/proc/meminfo` lacks a field of them, so that
/// a field unread is never a zero in the trend.
fn the_machine_s_own(machine: &Machine) -> Option<Vec<Measure>> {
    let text = machine.text("/proc/meminfo").ok()?;
    let field = |name: &str| meminfo(&text, name);
    let kib = |value: u64| i64::try_from(value.saturating_mul(1024)).unwrap_or(i64::MAX);
    Some(vec![
        Measure::new(
            "in-use",
            kib(field("MemTotal")?.saturating_sub(field("MemAvailable")?)),
            Unit::Bytes,
        ),
        Measure::new(
            "page-cache",
            kib(field("Cached")?.saturating_sub(field("Shmem")?)),
            Unit::Bytes,
        ),
        Measure::new(
            "kernel",
            kib(field("Slab")? + field("PageTables")? + field("Percpu")? + field("VmallocUsed")?),
            Unit::Bytes,
        ),
    ])
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Record {
    measured(machine, settings, &mut Wall)
}

/// The claim asked of `machine`, its wait made by `pace`: the session's
/// compositor found, the rest of [`SECONDS`] -- or the run's own seconds --
/// since its start waited out, and every process read and accounted, the
/// harness's own control group apart.
pub fn measured(machine: &Machine, settings: &Settings, pace: &mut impl Pace) -> Record {
    let seconds = u64::from(settings.seconds.unwrap_or(SECONDS));
    let mut record = Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Recorded,
        measures: Vec::new(),
        evidence: Vec::new(),
    };
    let Some(compositor) = session::compositors(machine).first().copied() else {
        record.verdict = Verdict::Unmet;
        record.evidence.push(format!(
            "no desktop session runs: no process runs {}",
            session::COMPOSITOR
        ));
        return record;
    };
    let rested = age(machine, compositor).unwrap_or(0);
    if rested < seconds {
        pace.pause(Duration::from_secs(seconds - rested));
    }
    // The session that rested is the one read: a compositor that ended in
    // the wait leaves nothing at rest to measure.
    let Some(rested) = age(machine, compositor) else {
        record.verdict = Verdict::Unmet;
        record.evidence.push(format!(
            "the session's compositor, {compositor}, ended while the session rested"
        ));
        return record;
    };
    record.evidence.push(format!(
        "the session's compositor, {compositor}, had run {rested} s when the machine was read"
    ));
    let own = machine
        .text("/proc/self/cgroup")
        .ok()
        .and_then(|text| cgroup(&text));
    let all = processes(machine);
    let account = account(&all, |process| measuring(process, own.as_deref()));
    let kib = |value: u64| i64::try_from(value.saturating_mul(1024)).unwrap_or(i64::MAX);
    record.measures = vec![
        Measure::new("held", kib(account.held), Unit::Bytes),
        Measure::new("session", kib(account.session), Unit::Bytes),
        Measure::new("system", kib(account.system), Unit::Bytes),
        Measure::new("measuring", kib(account.measuring), Unit::Bytes),
        Measure::new("huge-pages", kib(account.huge), Unit::Bytes),
        Measure::new(
            "processes",
            i64::try_from(account.processes).unwrap_or(i64::MAX),
            Unit::Count,
        ),
        Measure::new(
            "apps",
            i64::try_from(account.apps.len()).unwrap_or(i64::MAX),
            Unit::Count,
        ),
        Measure::new(
            "rested",
            i64::try_from(rested.saturating_mul(1000)).unwrap_or(i64::MAX),
            Unit::Milliseconds,
        ),
    ];
    match the_machine_s_own(machine) {
        Some(measures) => record.measures.extend(measures),
        None => record.evidence.push(
            "/proc/meminfo did not read whole: in use, the page cache and the kernel's own unsaid"
                .to_owned(),
        ),
    }
    record.evidence.push(format!(
        "{} processes hold {} of proportional set size: the logins {}, the system {}; {} of \
         their anonymous memory in transparent huge pages ({}); the measuring's own {} apart",
        account.processes,
        held(account.held),
        held(account.session),
        held(account.system),
        held(account.huge),
        machine.text(HUGE_PAGES).map_or_else(
            |_| "their setting unread".to_owned(),
            |setting| setting.trim().to_owned()
        ),
        held(account.measuring)
    ));
    record.evidence.push(apps_said(&account.apps));
    record.evidence.extend(
        account
            .largest
            .iter()
            .map(|process| format!("largest: {}", said(process))),
    );
    record.evidence.push(
        "no bound: GNOME's figure on this machine, measured the same way, is not measured yet \
         (measurement 0389 holds GNOME's on the desktop's QEMU machine)"
            .to_owned(),
    );
    record
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        Error, HUGE_PAGES, LARGEST, Part, Process, Rollup, SECONDS, UNNAMED, account, app,
        measured, measuring, part, read, said,
    };
    use crate::command::Settings;
    use crate::machine::Machine;
    use crate::pace::Pace;
    use crate::record::Verdict;
    use crate::session::COMPOSITOR;

    /// A rollup as the kernel writes one, of `pss` KiB, its parts in the
    /// order the kernel says them.
    fn rollup_text(pss: u64, anonymous: u64, file: u64, shared: u64) -> String {
        format!(
            "55a0c0000000-7ffd5a7fe000 ---p 00000000 00:00 0                          [rollup]\n\
             Rss:               {r} kB\nPss:               {pss} kB\nPss_Dirty:         1 kB\n\
             Pss_Anon:          {anonymous} kB\nPss_File:          {file} kB\n\
             Pss_Shmem:         {shared} kB\nShared_Clean:      0 kB\n\
             AnonHugePages:     {huge} kB\nSwapPss:           0 kB\n",
            huge = anonymous / 1024 * 1024,
            r = pss + 10
        )
    }

    fn process(pid: u32, name: &str, cgroup: &str, pss: u64) -> Process {
        Process {
            pid,
            name: name.to_owned(),
            cgroup: cgroup.to_owned(),
            rollup: Rollup {
                proportional: pss,
                anonymous: pss / 2,
                file: pss / 2,
                shared: 0,
                huge: 0,
            },
        }
    }

    #[test]
    fn a_rollup_reads_its_proportional_sizes_and_a_kernel_thread_s_reads_as_none() {
        assert_eq!(
            read(&rollup_text(1234, 1000, 200, 34)),
            Ok(Some(Rollup {
                proportional: 1234,
                anonymous: 1000,
                file: 200,
                shared: 34,
                huge: 0,
            }))
        );
        assert_eq!(read(""), Ok(None), "a kernel thread maps nothing");
        assert_eq!(
            read("a line of no field\nPss: 7 kB\n").map(|rollup| rollup.map(|r| r.proportional)),
            Ok(Some(7)),
            "a line without a field is passed over"
        );
        assert_eq!(read("Rss: 4 kB\nPss_Anon: 4 kB\n"), Ok(None));
    }

    #[test]
    fn a_rollup_with_a_size_that_does_not_read_is_refused_at_its_line() {
        assert_eq!(
            read("Rss: 1 kB\nPss: many kB\n"),
            Err(Error::Malformed {
                line: 2,
                field: "Pss".to_owned()
            })
        );
        assert_eq!(
            read("Pss: 1 kB\nPss_Shmem: 3 MB\n"),
            Err(Error::Malformed {
                line: 2,
                field: "Pss_Shmem".to_owned()
            })
        );
    }

    #[test]
    fn the_logins_the_system_and_the_measuring_are_counted_apart() {
        let session = "/user.slice/user-1000.slice/session-c1.scope";
        let reader = "/user.slice/user-0.slice/session-4.scope";
        let all = [
            process(1, "systemd", "/init.scope", 12_000),
            process(
                300,
                "systemd-journal",
                "/system.slice/systemd-journald.service",
                11_000,
            ),
            process(900, "atomos-composit", session, 190_000),
            process(901, "atomos-composit", "/user.slice", 5),
            process(902, "bash", reader, 3_000),
            process(903, "user-ish", "/user.slice-not", 7),
        ];
        let counted = account(&all, |process| process.cgroup == reader);
        assert_eq!(counted.session, 190_005);
        assert_eq!(
            counted.system, 23_007,
            "a slice named like the logins' is not theirs"
        );
        assert_eq!(counted.measuring, 3_000);
        assert_eq!(counted.held, 213_012);
        assert_eq!(counted.processes, 5);
        assert_eq!(
            counted
                .largest
                .iter()
                .map(|process| process.pid)
                .collect::<Vec<_>>(),
            [900, 1, 300, 903, 901]
        );
        assert_eq!(part(&all[4], |_| false), Part::Session);
    }

    #[test]
    fn the_largest_are_ten_and_equal_sizes_go_by_their_number() {
        let all: Vec<Process> = (0..15)
            .map(|pid| process(100 - pid, "p", "/system.slice/x.service", 500))
            .collect();
        let counted = account(&all, |_| false);
        assert_eq!(counted.largest.len(), LARGEST);
        assert_eq!(counted.largest[0].pid, 86);
        assert_eq!(counted.largest[9].pid, 95);
    }

    #[test]
    fn a_process_is_said_by_its_parts_in_mebibytes() {
        assert_eq!(
            said(&Process {
                pid: 7,
                name: "gnome-shell".to_owned(),
                cgroup: "/user.slice/user-1000.slice/session-2.scope".to_owned(),
                rollup: Rollup {
                    proportional: 204_800,
                    anonymous: 153_600,
                    file: 51_200,
                    shared: 1_536,
                    huge: 4_096,
                },
            }),
            "7 gnome-shell: 200\u{a0}MiB (150\u{a0}MiB anonymous, 50\u{a0}MiB of files, \
             1.5\u{a0}MiB shared; 4\u{a0}MiB resident in huge pages) in \
             /user.slice/user-1000.slice/session-2.scope"
        );
    }

    /// A clock that counts its pauses and moves the machine's uptime on
    /// by each.
    struct Resting {
        machine: Machine,
        up: u64,
        paused: Vec<Duration>,
    }

    impl Pace for Resting {
        fn now(&mut self) -> i64 {
            0
        }

        fn pause(&mut self, duration: Duration) {
            self.paused.push(duration);
            self.up += duration.as_secs();
            self.machine
                .write("/proc/uptime", &format!("{}.37 50.00\n", self.up))
                .expect("written");
        }
    }

    /// A process laid out as `/proc` shows it, started `started` ticks
    /// after the boot.
    fn laid(
        machine: &Machine,
        pid: &str,
        exe: Option<&str>,
        cgroup: &str,
        rollup: &str,
        started: u64,
    ) {
        let directory = machine.path(&format!("/proc/{pid}"));
        std::fs::create_dir_all(&directory).expect("laid out");
        if let Some(exe) = exe {
            std::os::unix::fs::symlink(exe, directory.join("exe")).expect("linked");
        }
        let name = exe.map_or("kworker/0:1", |exe| exe.rsplit('/').next().unwrap_or(exe));
        machine
            .write(&format!("/proc/{pid}/comm"), &format!("{name}\n"))
            .expect("written");
        machine
            .write(&format!("/proc/{pid}/cgroup"), &format!("0::{cgroup}\n"))
            .expect("written");
        machine
            .write(&format!("/proc/{pid}/smaps_rollup"), rollup)
            .expect("written");
        machine
            .write(
                &format!("/proc/{pid}/stat"),
                &format!(
                    "{pid} (a name) with) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {started} 0 0\n"
                ),
            )
            .expect("written");
    }

    fn a_machine(directory: &std::path::Path) -> Machine {
        let machine = Machine::under(directory);
        let session = "/user.slice/user-1000.slice/session-c1.scope";
        laid(
            &machine,
            "900",
            Some(COMPOSITOR),
            session,
            &rollup_text(190_000, 120_000, 70_000, 0),
            4_000,
        );
        laid(
            &machine,
            "1",
            Some("/usr/lib/systemd/systemd"),
            "/init.scope",
            &rollup_text(12_000, 6_000, 6_000, 0),
            1,
        );
        laid(&machine, "2", None, "/", "", 1);
        laid(
            &machine,
            "77",
            Some("/run/atomos-hardware-harness/atomos-hardware-harness"),
            "/system.slice/atomos-hardware-harness.service",
            &rollup_text(4_000, 3_000, 1_000, 0),
            30_000,
        );
        std::os::unix::fs::symlink("77", machine.path("/proc/self")).expect("linked");
        std::fs::create_dir_all(machine.path("/sys/kernel/mm/transparent_hugepage"))
            .expect("laid out");
        machine
            .write(HUGE_PAGES, "[always] madvise never\n")
            .expect("written");
        machine
            .write("/proc/uptime", "100.37 50.00\n")
            .expect("written");
        machine
            .write(
                "/proc/meminfo",
                "MemTotal: 3000000 kB\nMemFree: 2000000 kB\nMemAvailable: 2400000 kB\n\
                 Cached: 300000 kB\nShmem: 20000 kB\nSlab: 60000 kB\nPageTables: 5000 kB\n\
                 Percpu: 1000 kB\nVmallocUsed: 40000 kB\n",
            )
            .expect("written");
        machine
    }

    #[test]
    fn the_session_rests_its_five_minutes_and_every_process_is_accounted_but_the_harness() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = a_machine(directory.path());
        let mut pace = Resting {
            machine: machine.clone(),
            up: 100,
            paused: Vec::new(),
        };
        let record = measured(&machine, &Settings::default(), &mut pace);
        // Started 40 s after the boot, at 100 s it had run 60 s: 240 s more.
        assert_eq!(pace.paused, [Duration::from_secs(u64::from(SECONDS) - 60)]);
        assert_eq!(record.verdict, Verdict::Recorded);
        let measure = |name: &str| {
            record
                .measures
                .iter()
                .find(|measure| measure.name == name)
                .map_or_else(|| panic!("no {name}"), |measure| measure.value)
        };
        assert_eq!(measure("held"), 202_000 * 1024);
        assert_eq!(measure("session"), 190_000 * 1024);
        assert_eq!(measure("system"), 12_000 * 1024);
        assert_eq!(measure("measuring"), 4_000 * 1024);
        // 120,000 KiB of the compositor's anonymous memory, 117 MiB of it
        // whole huge pages, and 6,000 of the service manager's, 5 MiB.
        assert_eq!(measure("huge-pages"), (119_808 + 5_120) * 1024);
        assert_eq!(measure("processes"), 2);
        assert_eq!(measure("in-use"), 600_000 * 1024);
        assert_eq!(measure("page-cache"), 280_000 * 1024);
        assert_eq!(measure("kernel"), 106_000 * 1024);
        assert_eq!(measure("rested"), 300_000);
        assert_eq!(
            record.evidence[0],
            "the session's compositor, 900, had run 300 s when the machine was read"
        );
        assert!(
            record.evidence[1].contains("in transparent huge pages ([always] madvise never)"),
            "{:?}",
            record.evidence
        );
        assert_eq!(
            record.evidence[2],
            "no app ran in a login: the desktop alone, as the owner's measure asks"
        );
        assert_eq!(measure("apps"), 0);
        assert!(
            record.evidence[3].starts_with("largest: 900 atomos-compositor: 186\u{a0}MiB"),
            "{:?}",
            record.evidence
        );
    }

    #[test]
    fn the_apps_that_ran_in_a_login_are_said_by_their_units() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = a_machine(directory.path());
        let manager = "/user.slice/user-1000.slice/user@1000.service/app.slice";
        for (pid, unit) in [
            ("910", "app-org.atomos.Files.service"),
            ("911", "app-org.atomos.Files.service"),
            ("912", "app-gnome-org.atomos.Clocks-4711.scope"),
        ] {
            laid(
                &machine,
                pid,
                Some("/usr/bin/an-app"),
                &format!("{manager}/{unit}"),
                &rollup_text(2_000, 1_000, 1_000, 0),
                9_000,
            );
        }
        // A service of the system named like an app is none of a login's,
        // and root's reading login is the measuring's own.
        laid(
            &machine,
            "913",
            Some("/usr/bin/a-service"),
            "/system.slice/app-like.service",
            &rollup_text(2_000, 1_000, 1_000, 0),
            9_000,
        );
        laid(
            &machine,
            "914",
            Some("/usr/bin/a-reader"),
            "/user.slice/user-0.slice/user@0.service/app.slice/app-reader.service",
            &rollup_text(2_000, 1_000, 1_000, 0),
            9_000,
        );
        let mut pace = Resting {
            machine: machine.clone(),
            up: 100,
            paused: Vec::new(),
        };
        let record = measured(&machine, &Settings::default(), &mut pace);
        assert_eq!(
            record.evidence[2],
            "2 apps ran in a login, which the owner's measure is without: \
             app-gnome-org.atomos.Clocks-4711.scope, app-org.atomos.Files.service"
        );
        assert!(
            record
                .measures
                .iter()
                .any(|measure| measure.name == "apps" && measure.value == 2),
            "{:?}",
            record.measures
        );
    }

    #[test]
    fn an_app_s_unit_is_the_last_of_its_groups_named_so_under_the_logins() {
        let manager = "/user.slice/user-1000.slice/user@1000.service";
        assert_eq!(
            app(&format!("{manager}/app.slice/app-org.atomos.Files.service")),
            Some("app-org.atomos.Files.service")
        );
        assert_eq!(
            app(&format!(
                "{manager}/app.slice/app-org.atomos.Files.service/its-own"
            )),
            Some("app-org.atomos.Files.service")
        );
        assert_eq!(
            app(&format!("{manager}/app.slice/app-gnome-x-12.scope")),
            Some("app-gnome-x-12.scope")
        );
        for none in [
            format!("{manager}/app.slice"),
            format!("{manager}/session.slice/atomos-desktop.service"),
            format!("{manager}/app.slice/app-not-a-unit"),
            "/system.slice/app-x.service".to_owned(),
            "/user.slice-not/app-x.service".to_owned(),
        ] {
            assert_eq!(app(&none), None, "{none}");
        }
    }

    #[test]
    fn a_name_or_group_that_is_not_utf_8_takes_no_process_out_of_the_sum() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = a_machine(directory.path());
        laid(
            &machine,
            "920",
            Some("/usr/bin/hidden"),
            "/user.slice/user-1000.slice/session-c1.scope",
            &rollup_text(50_000, 40_000, 10_000, 0),
            9_000,
        );
        std::fs::write(machine.path("/proc/920/comm"), b"hid\xffden\n").expect("named");
        laid(
            &machine,
            "921",
            Some("/usr/bin/grouped"),
            "/",
            &rollup_text(7_000, 4_000, 3_000, 0),
            9_000,
        );
        std::fs::write(
            machine.path("/proc/921/cgroup"),
            b"0::/user.slice/user-1000.slice/user@1000.service/odd\xfe\n",
        )
        .expect("grouped");
        laid(
            &machine,
            "922",
            Some("/usr/bin/unnamed"),
            "/system.slice/x.service",
            &rollup_text(1_000, 500, 500, 0),
            9_000,
        );
        std::fs::remove_file(machine.path("/proc/922/comm")).expect("unnamed");
        let all = super::processes(&machine);
        let by = |pid: u32| {
            all.iter()
                .find(|process| process.pid == pid)
                .unwrap_or_else(|| panic!("{pid} not counted: {all:?}"))
        };
        assert_eq!(by(920).name, "hid\u{fffd}den");
        assert_eq!(by(920).rollup.proportional, 50_000);
        assert_eq!(
            by(921).cgroup,
            "/user.slice/user-1000.slice/user@1000.service/odd\u{fffd}"
        );
        assert_eq!(by(922).name, UNNAMED);
        // A process whose control group is gone has ended: not counted.
        std::fs::remove_file(machine.path("/proc/922/cgroup")).expect("ended");
        assert!(
            super::processes(&machine)
                .iter()
                .all(|process| process.pid != 922)
        );
    }

    #[test]
    fn a_session_that_rested_its_seconds_already_is_read_at_once() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = a_machine(directory.path());
        machine
            .write("/proc/uptime", "1000.00 50.00\n")
            .expect("written");
        let mut pace = Resting {
            machine: machine.clone(),
            up: 1000,
            paused: Vec::new(),
        };
        let record = measured(
            &machine,
            &Settings {
                seconds: Some(60),
                ..Settings::default()
            },
            &mut pace,
        );
        assert_eq!(pace.paused, [] as [Duration; 0]);
        assert_eq!(record.verdict, Verdict::Recorded);
    }

    #[test]
    fn the_measuring_s_own_are_root_s_logins_the_test_slice_and_the_reader_s_own_group() {
        let at = |cgroup: &str| process(1, "p", cgroup, 1);
        let own = Some("/system.slice/atomos-hardware-harness.service");
        for cgroup in [
            "/user.slice/user-0.slice/session-4.scope",
            "/user.slice/user-0.slice/user@0.service/init.scope",
            "/atomos.slice/atomos-test.slice/atomos-testd.service",
            "/system.slice/atomos-hardware-harness.service",
        ] {
            assert!(measuring(&at(cgroup), own), "{cgroup}");
        }
        for cgroup in [
            "/user.slice/user-1000.slice/session-c1.scope",
            "/user.slice/user-01.slice/session-2.scope",
            "/system.slice/atomos-hardware-harness.service",
            "/atomos.slice/atomos-time.service",
        ] {
            assert!(!measuring(&at(cgroup), None), "{cgroup}");
        }
    }

    /// A clock whose one pause ends the compositor: its process gone.
    struct Ending {
        machine: Machine,
    }

    impl Pace for Ending {
        fn now(&mut self) -> i64 {
            0
        }

        fn pause(&mut self, _duration: Duration) {
            std::fs::remove_dir_all(self.machine.path("/proc/900")).expect("ended");
        }
    }

    #[test]
    fn a_compositor_that_ends_while_the_session_rests_leaves_the_claim_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = a_machine(directory.path());
        let mut pace = Ending {
            machine: machine.clone(),
        };
        let record = measured(&machine, &Settings::default(), &mut pace);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            ["the session's compositor, 900, ended while the session rested"]
        );
        assert_eq!(record.measures.len(), 0, "{:?}", record.measures);
    }

    #[test]
    fn what_the_machine_does_not_say_is_said_unread_and_never_counted_as_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = a_machine(directory.path());
        std::fs::remove_file(machine.path(HUGE_PAGES)).expect("removed");
        machine
            .write(
                "/proc/meminfo",
                "MemTotal: 3000000 kB\nMemAvailable: 2400000 kB\n",
            )
            .expect("written");
        let mut pace = Resting {
            machine: machine.clone(),
            up: 100,
            paused: Vec::new(),
        };
        let record = measured(&machine, &Settings::default(), &mut pace);
        assert_eq!(record.verdict, Verdict::Recorded);
        assert!(
            record
                .measures
                .iter()
                .all(|measure| !["in-use", "page-cache", "kernel"].contains(&measure.name.as_str())),
            "{:?}",
            record.measures
        );
        assert_eq!(
            record.evidence[1],
            "/proc/meminfo did not read whole: in use, the page cache and the kernel's own unsaid"
        );
        assert!(
            record.evidence[2].contains("in transparent huge pages (their setting unread)"),
            "{:?}",
            record.evidence
        );
    }

    /// `rollup` as the kernel writes it, every field it writes in its order,
    /// the sizes after `pad` spaces.
    fn kernel_s_rollup(rollup: Rollup, pad: usize) -> String {
        let field = |name: &str, kib: u64| format!("{name}:{} {kib} kB\n", " ".repeat(pad));
        [
            "00400000-7ffd5a7fe000 ---p 00000000 00:00 0 [rollup]\n".to_owned(),
            field("Rss", rollup.proportional),
            field("Pss", rollup.proportional),
            field("Pss_Dirty", rollup.anonymous),
            field("Pss_Anon", rollup.anonymous),
            field("Pss_File", rollup.file),
            field("Pss_Shmem", rollup.shared),
            field("Shared_Clean", 0),
            field("Anonymous", rollup.anonymous),
            field("AnonHugePages", rollup.huge),
            field("ShmemPmdMapped", 0),
            field("SwapPss", 0),
            field("Locked", 0),
        ]
        .concat()
    }

    /// The control groups a process of the property tests is in: the
    /// logins', an app's, the system's, the measuring's, and the root.
    const GROUPS: [&str; 7] = [
        "/user.slice/user-1000.slice/session-c1.scope",
        "/user.slice/user-1000.slice/user@1000.service/app.slice/app-a.service",
        "/user.slice/user-1000.slice/user@1000.service/app.slice/app-b.service",
        "/system.slice/systemd-journald.service",
        "/init.scope",
        "/user.slice/user-0.slice/session-4.scope",
        "/atomos.slice/atomos-test.slice/atomos-testd.service",
    ];

    /// The processes the property tests account: of each, its control
    /// group's index in [`GROUPS`], its size and its huge pages.
    fn processes_of(laid: &[(usize, u64, u64)]) -> Vec<Process> {
        laid.iter()
            .zip(1_u32..)
            .map(|(&(group, pss, huge), pid)| {
                let mut laid = process(pid, "p", GROUPS[group % GROUPS.len()], pss);
                laid.rollup.huge = huge;
                laid
            })
            .collect()
    }

    /// What [`account`] must hold of any processes, said as the first
    /// broken, or none.
    fn account_broken(all: &[Process]) -> Option<String> {
        let counted = account(all, |process| measuring(process, None));
        let mine: Vec<&Process> = all
            .iter()
            .filter(|process| !measuring(process, None))
            .collect();
        let sum: u64 = all.iter().map(|process| process.rollup.proportional).sum();
        let huge: u64 = mine.iter().map(|process| process.rollup.huge).sum();
        let sizes: Vec<(u64, u32)> = counted
            .largest
            .iter()
            .map(|process| (process.rollup.proportional, process.pid))
            .collect();
        let least_named = sizes.last().map_or(0, |&(pss, _)| pss);
        let largest_unnamed = mine
            .iter()
            .filter(|process| sizes.iter().all(|&(_, pid)| pid != process.pid))
            .map(|process| process.rollup.proportional)
            .max()
            .unwrap_or(0);
        [
            (
                counted.held == counted.session + counted.system,
                "held is the logins' and the system's",
            ),
            (
                counted.held + counted.measuring == sum,
                "held and the measuring's are every process's",
            ),
            (counted.huge == huge, "the huge pages are the held's"),
            (
                counted.processes == mine.len(),
                "every held process counted",
            ),
            (
                counted.largest.len() == mine.len().min(LARGEST),
                "the largest are ten, or all",
            ),
            (
                sizes.windows(2).all(|pair| {
                    pair[0].0 > pair[1].0 || (pair[0].0 == pair[1].0 && pair[0].1 < pair[1].1)
                }),
                "the largest go by size, then by number",
            ),
            (
                largest_unnamed <= least_named,
                "no process left out is larger than one named",
            ),
            (
                counted.apps.windows(2).all(|pair| pair[0] < pair[1]),
                "the apps sorted, each once",
            ),
        ]
        .into_iter()
        .find(|&(held, _)| !held)
        .map(|(_, what)| what.to_owned())
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_rollup_the_kernel_writes_reads_back_whole(
            proportional in 0_u64..1 << 40,
            anonymous in 0_u64..1 << 40,
            file in 0_u64..1 << 40,
            shared in 0_u64..1 << 40,
            huge in 0_u64..1 << 40,
            pad in 0_usize..12,
        ) {
            let rollup = Rollup { proportional, anonymous, file, shared, huge };
            proptest::prop_assert_eq!(read(&kernel_s_rollup(rollup, pad)), Ok(Some(rollup)));
        }

        #[test]
        fn any_processes_are_accounted_whole(
            laid in proptest::collection::vec((0_usize..7, 0_u64..1 << 32, 0_u64..1 << 30), 0..40),
        ) {
            proptest::prop_assert_eq!(account_broken(&processes_of(&laid)), None);
        }
    }

    #[test]
    fn a_machine_with_no_session_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/proc")).expect("laid out");
        let mut pace = Resting {
            machine: machine.clone(),
            up: 0,
            paused: Vec::new(),
        };
        let record = measured(&machine, &Settings::default(), &mut pace);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(record.measures.len(), 0, "{:?}", record.measures);
        assert_eq!(pace.paused, [] as [Duration; 0]);
    }
}

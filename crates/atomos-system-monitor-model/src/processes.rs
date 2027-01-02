// SPDX-License-Identifier: GPL-3.0-or-later

//! The Processes page's table: each process of a [`Sample`] as a row, its
//! processor share and its storage rates taken from the sample before
//! (upstream's `src/proctable.cpp`, `update_info`), which rows are shown,
//! how a search matches them, its [`Column`]s and how each orders them, and
//! the [`forest`] of the dependencies view.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::str::FromStr;

use atomos_gettext::Message;
use atomos_matching::folded;

use crate::accounts::Accounts;
use crate::proc::USER_HZ;
use crate::proc::stat::State;
use crate::ratio::{fraction, real};
use crate::sample::{Extra, ProcessSample, Sample};

/// A row of the table.
#[derive(Debug, Clone, PartialEq)]
pub struct Process {
    /// Its ID.
    pub pid: u32,
    /// Its parent's ID.
    pub parent: u32,
    /// Its name ([`name`]).
    pub name: String,
    /// Its real user ID.
    pub uid: u32,
    /// Its user's account name, or the number where there is none.
    pub user: String,
    /// Its state: running where it used the processor since the sample
    /// before, whatever the kernel's letter said at the moment it was read
    /// (upstream's #606579), so that a busy process is not shown asleep.
    pub state: State,
    /// Its share of the processors' time since the sample before, in
    /// percent: of the whole machine where [`table`] divides by the
    /// processors' count -- upstream's default ("Divide CPU usage by CPU
    /// count") -- from nought to a hundred; of one processor otherwise, up
    /// to a hundred for each; nought in the first sample.
    pub cpu: f64,
    /// Its anonymous and shared memory, the Memory column: its resident
    /// anonymous pages and shared memory (`RssAnon` and `RssShmem`), in bytes
    /// -- what it holds that the kernel cannot take back as it takes the page
    /// cache, as the machine's programs are counted
    /// ([`atomos_hardware::usage`]). Shared memory is in every process that
    /// maps it: a buffer the compositor and a client both map is in both rows
    /// and once in the machine's programs, so the rows can add up to more
    /// than those. Not its proportional share (`smaps_rollup`'s `Pss`), which
    /// takes a lock of the process's memory map to read and is another user's
    /// to withhold; not upstream's resident less shared, which left its
    /// shared memory out, a compositor's and a graphics program's buffers
    /// among it.
    pub memory: u64,
    /// Its address space, in bytes.
    pub virtual_memory: u64,
    /// Its resident memory, in bytes.
    pub resident_memory: u64,
    /// Of that, what is shared, in bytes.
    pub shared_memory: u64,
    /// The private memory it changed, in bytes, where it was read.
    pub writable_memory: Option<u64>,
    /// The processor time it used since it started, in centiseconds.
    pub cpu_time: u64,
    /// When it started, in seconds since the epoch.
    pub started: u64,
    /// Its nice value.
    pub nice: i32,
    /// The kernel's priority of it.
    pub priority: i64,
    /// The bytes a second it read since the sample before.
    pub disk_read: Option<f64>,
    /// The bytes a second it wrote since the sample before.
    pub disk_write: Option<f64>,
    /// The bytes it read since it started, where its user may know.
    pub disk_read_total: Option<u64>,
    /// The bytes it wrote since it started, where its user may know.
    pub disk_write_total: Option<u64>,
    /// Its security module's label, where it was read.
    pub security_context: Option<String>,
    /// The kernel function it waits in, where it was read and waits.
    pub waiting_channel: Option<String>,
    /// Its control groups, where they were read.
    pub control_group: Option<String>,
    /// When it started, in clock ticks after boot.
    pub start_ticks: u64,
    /// Its command line, the arguments joined by spaces.
    pub arguments: String,
}

/// The rows of `current`, in the order of their IDs, each set against its
/// own row of `previous` -- the same ID and start -- where there is one,
/// each processor share divided by the processors' count where `divided`.
#[must_use]
pub fn table(
    previous: Option<&Sample>,
    current: &Sample,
    accounts: &Accounts,
    divided: bool,
) -> Vec<Process> {
    let elapsed = previous.map(|previous| Elapsed::between(previous, current));
    let scale = if divided {
        1.0
    } else {
        real(u64::try_from(current.cpus.each.len().max(1)).unwrap_or(1))
    };
    current
        .processes
        .iter()
        .map(|process| {
            let before = previous.and_then(|previous| {
                previous
                    .processes
                    .binary_search_by_key(&process.stat.pid, |before| before.stat.pid)
                    .ok()
                    .map(|at| &previous.processes[at])
                    .filter(|before| before.stat.start_ticks == process.stat.start_ticks)
            });
            let mut row = row(process, before, elapsed.unwrap_or_default(), accounts);
            row.cpu *= scale;
            row.started = current
                .cpus
                .boot
                .saturating_add(process.stat.start_ticks / USER_HZ);
            row
        })
        .collect()
}

/// The time between two samples: the processors' ticks, all of them
/// together, and the seconds.
#[derive(Debug, Clone, Copy, Default)]
struct Elapsed {
    ticks: u64,
    seconds: f64,
}

impl Elapsed {
    fn between(previous: &Sample, current: &Sample) -> Self {
        let centiseconds = current
            .uptime
            .centiseconds
            .saturating_sub(previous.uptime.centiseconds);
        Self {
            ticks: current
                .cpus
                .total
                .total()
                .saturating_sub(previous.cpus.total.total()),
            seconds: real(centiseconds) / 100.0,
        }
    }
}

/// One process's row; its start in the epoch's seconds is [`table`]'s to
/// set, which knows the boot.
fn row(
    process: &ProcessSample,
    before: Option<&ProcessSample>,
    elapsed: Elapsed,
    accounts: &Accounts,
) -> Process {
    let stat = &process.stat;
    let cpu_ticks = stat.user_ticks.saturating_add(stat.system_ticks);
    let used = before.map_or(0, |before| {
        cpu_ticks.saturating_sub(
            before
                .stat
                .user_ticks
                .saturating_add(before.stat.system_ticks),
        )
    });
    let cpu = fraction(used, elapsed.ticks) * 100.0;
    let rate = |now: Option<u64>, then: Option<u64>| match (now, then) {
        (Some(now), Some(then)) if elapsed.seconds > 0.0 => {
            Some(real(now.saturating_sub(then)) / elapsed.seconds)
        }
        (Some(_), _) => Some(0.0),
        (None, _) => None,
    };
    let io = process.io;
    let io_before = before.and_then(|before| before.io);
    let extras = process.extras.clone();
    Process {
        pid: stat.pid,
        parent: stat.parent,
        name: name(&stat.name, &process.arguments),
        uid: process.uid,
        user: accounts.name_of(process.uid),
        state: if used > 0 { State::Running } else { stat.state },
        cpu,
        memory: process.private,
        virtual_memory: process.virtual_size,
        resident_memory: process.resident,
        shared_memory: process.shared,
        writable_memory: extras.writable,
        cpu_time: cpu_ticks.saturating_mul(100) / USER_HZ,
        started: 0,
        nice: stat.nice,
        priority: stat.priority,
        disk_read: rate(
            io.map(|io| io.read_bytes),
            io_before.map(|io| io.read_bytes),
        ),
        disk_write: rate(
            io.map(|io| io.write_bytes),
            io_before.map(|io| io.write_bytes),
        ),
        disk_read_total: io.map(|io| io.read_bytes),
        disk_write_total: io.map(|io| io.write_bytes),
        security_context: extras.security_context,
        waiting_channel: extras.waiting_channel,
        control_group: extras.control_group,
        start_ticks: stat.start_ticks,
        arguments: process.arguments.join(" "),
    }
}

/// A process's name as upstream's `get_process_name` makes it: the kernel
/// keeps only the first 15 bytes of a program's name, so where the last
/// part of the first or second argument -- the program, or the script an
/// interpreter runs -- begins with that name, it is the name in full.
#[must_use]
pub fn name(comm: &str, arguments: &[String]) -> String {
    arguments
        .iter()
        .take(2)
        .map(|argument| base_name(argument))
        .find(|base| base.starts_with(comm))
        .map_or_else(|| comm.to_owned(), str::to_owned)
}

/// The last part of a path, as `g_path_get_basename` gives it: trailing
/// slashes passed over, `/` for slashes alone and `.` for nothing.
fn base_name(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    match (trimmed.rsplit('/').next(), path.is_empty()) {
        (_, true) => ".",
        (Some("") | None, false) => "/",
        (Some(base), false) => base,
    }
}

/// Whose processes the table shows (upstream's `show-whose-processes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Shown {
    /// Every process.
    All,
    /// The person's own: upstream's default.
    #[default]
    Mine,
    /// Those running, or that used the processor since the sample before.
    Active,
}

/// A word that names no [`Shown`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("\"{word}\" names no choice of whose processes are shown: all, user or active")]
pub struct Unknown {
    /// The word.
    pub word: String,
}

impl Shown {
    /// The word upstream's setting stores it as.
    #[must_use]
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Mine => "user",
            Self::Active => "active",
        }
    }

    /// Whether `process` is shown to the person whose user ID is `own_uid`.
    #[must_use]
    pub fn shows(self, process: &Process, own_uid: u32) -> bool {
        match self {
            Self::All => true,
            Self::Mine => process.uid == own_uid,
            Self::Active => process.state == State::Running,
        }
    }
}

impl FromStr for Shown {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Unknown> {
        [Self::All, Self::Mine, Self::Active]
            .into_iter()
            .find(|shown| shown.word() == word)
            .ok_or_else(|| Unknown {
                word: word.to_owned(),
            })
    }
}

/// Whether `process` matches what a person typed in the search, as
/// upstream's `iter_matches_search_key` does: the query split at bars and
/// white space into words -- any white space, as the desktop's one
/// matching splits, where upstream splits at the ASCII space -- and a row
/// matched where any word is in its name, its user, its ID or its command
/// line, case and accents aside by the desktop's one folding ([`atomos_matching::folded`], decision 0205),
/// where upstream lowers case alone. Upstream joins the words into a
/// regular expression and falls back to the words escaped where that is
/// none; a person types words, so they are matched as written, and `c++`
/// or `[kworker` match rather than fall back. A word that folds to
/// nothing, a mark alone, is no word.
#[must_use]
pub fn matches(process: &Process, query: &str) -> bool {
    let mut words = query
        .split(|character: char| character == '|' || character.is_whitespace())
        .map(folded)
        .filter(|word| !word.is_empty())
        .peekable();
    if words.peek().is_none() {
        return true;
    }
    let pid = process.pid.to_string();
    let fields = [
        folded(&process.name),
        folded(&process.user),
        pid,
        folded(&process.arguments),
    ];
    words.any(|word| fields.iter().any(|field| field.contains(&word)))
}

/// A column of the table: what it shows, and what it may be ordered by.
/// The X server's memory, upstream's eighth, is not one: the atomos Desktop
/// runs no X server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Column {
    /// The name.
    Name,
    /// The user.
    User,
    /// The status.
    Status,
    /// The address space.
    VirtualMemory,
    /// The resident memory.
    ResidentMemory,
    /// The private memory changed.
    WritableMemory,
    /// The shared memory.
    SharedMemory,
    /// The processor share.
    Cpu,
    /// The processor time.
    CpuTime,
    /// When it started.
    Started,
    /// The nice value.
    Nice,
    /// The ID.
    Pid,
    /// The security module's label.
    SecurityContext,
    /// The command line.
    CommandLine,
    /// The memory: its own, anonymous and shared.
    Memory,
    /// The kernel function it waits in.
    WaitingChannel,
    /// The control groups.
    ControlGroup,
    /// The bytes read since it started.
    DiskReadTotal,
    /// The bytes written since it started.
    DiskWriteTotal,
    /// The bytes read a second.
    DiskRead,
    /// The bytes written a second.
    DiskWrite,
    /// The priority, in words.
    Priority,
}

/// The note upstream gives the Waiting Channel column's title.
const WAITING_CHANNEL_NOTE: &str =
    "xgettext: combined noun, the function the process is waiting in, see wchan ps(1)";

impl Column {
    /// Every column, in upstream's order.
    pub const ALL: [Self; 22] = [
        Self::Name,
        Self::User,
        Self::Status,
        Self::VirtualMemory,
        Self::ResidentMemory,
        Self::WritableMemory,
        Self::SharedMemory,
        Self::Cpu,
        Self::CpuTime,
        Self::Started,
        Self::Nice,
        Self::Pid,
        Self::SecurityContext,
        Self::CommandLine,
        Self::Memory,
        Self::WaitingChannel,
        Self::ControlGroup,
        Self::DiskReadTotal,
        Self::DiskWriteTotal,
        Self::DiskRead,
        Self::DiskWrite,
        Self::Priority,
    ];

    /// The word the settings keep it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::User => "user",
            Self::Status => "status",
            Self::VirtualMemory => "virtual-memory",
            Self::ResidentMemory => "resident-memory",
            Self::WritableMemory => "writable-memory",
            Self::SharedMemory => "shared-memory",
            Self::Cpu => "cpu",
            Self::CpuTime => "cpu-time",
            Self::Started => "started",
            Self::Nice => "nice",
            Self::Pid => "pid",
            Self::SecurityContext => "security-context",
            Self::CommandLine => "command-line",
            Self::Memory => "memory",
            Self::WaitingChannel => "waiting-channel",
            Self::ControlGroup => "control-group",
            Self::DiskReadTotal => "disk-read-total",
            Self::DiskWriteTotal => "disk-write-total",
            Self::DiskRead => "disk-read",
            Self::DiskWrite => "disk-write",
            Self::Priority => "priority",
        }
    }

    /// Its title, upstream's (`src/proctable.cpp`).
    #[must_use]
    pub const fn title(self) -> Message {
        Message::new(match self {
            Self::Name => "Name",
            Self::User => "User",
            Self::Status => "Status",
            Self::VirtualMemory => "Virtual Memory",
            Self::ResidentMemory => "Resident Memory",
            Self::WritableMemory => "Writable Memory",
            Self::SharedMemory => "Shared Memory",
            Self::Cpu => "CPU",
            Self::CpuTime => "CPU Time",
            Self::Started => "Started",
            Self::Nice => "Nice",
            Self::Pid => "ID",
            Self::SecurityContext => "Security Context",
            Self::CommandLine => "Command Line",
            Self::Memory => "Memory",
            Self::WaitingChannel => "Waiting Channel",
            Self::ControlGroup => "Control Group",
            Self::DiskReadTotal => "Disk Read Total",
            Self::DiskWriteTotal => "Disk Write Total",
            Self::DiskRead => "Disk Read",
            Self::DiskWrite => "Disk Write",
            Self::Priority => "Priority",
        })
    }

    /// Whether its values are numbers, aligned to the end (#375).
    #[must_use]
    pub const fn is_numeric(self) -> bool {
        matches!(
            self,
            Self::VirtualMemory
                | Self::ResidentMemory
                | Self::WritableMemory
                | Self::SharedMemory
                | Self::Cpu
                | Self::CpuTime
                | Self::Nice
                | Self::Pid
                | Self::Memory
                | Self::DiskReadTotal
                | Self::DiskWriteTotal
                | Self::DiskRead
                | Self::DiskWrite
        )
    }

    /// The file beyond those every table reads that it needs.
    #[must_use]
    pub const fn extra(self) -> Option<Extra> {
        match self {
            Self::WritableMemory => Some(Extra::Writable),
            Self::SecurityContext => Some(Extra::SecurityContext),
            Self::WaitingChannel => Some(Extra::WaitingChannel),
            Self::ControlGroup => Some(Extra::ControlGroup),
            _ => None,
        }
    }
}

/// A word that names no [`Column`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("\"{word}\" names no column of the processes")]
pub struct UnknownColumn {
    /// The word.
    pub word: String,
}

impl FromStr for Column {
    type Err = UnknownColumn;

    fn from_str(word: &str) -> Result<Self, UnknownColumn> {
        Self::ALL
            .into_iter()
            .find(|column| column.word() == word)
            .ok_or_else(|| UnknownColumn {
                word: word.to_owned(),
            })
    }
}

/// Every column title, for the messages' listing.
pub(crate) fn messages() -> Vec<Message> {
    Column::ALL.into_iter().map(Column::title).collect()
}

/// Upstream's note of `message`, where it has one.
pub(crate) fn note(message: Message) -> Option<&'static str> {
    (message == Column::WaitingChannel.title()).then_some(WAITING_CHANNEL_NOTE)
}

/// How `column` orders `one` before `other`, ascending: text in the
/// desktop's one order of names ([`atomos_matching::compare_names`],
/// decision 0205: numbers within it by their value, then accents, case and
/// leading zeros); numbers by value, a value the
/// person may not know lowest; the status by the state; the priority from
/// the lowest to the highest, the nice value's reverse; and rows that are
/// equal there by their IDs, so that the order never depends on the order
/// the rows came in.
#[must_use]
pub fn compare(column: Column, one: &Process, other: &Process) -> Ordering {
    let text = atomos_matching::compare_names;
    let optional = |one: Option<&String>, other: Option<&String>| match (one, other) {
        (Some(one), Some(other)) => text(one, other),
        (one, other) => one.is_some().cmp(&other.is_some()),
    };
    let by = match column {
        Column::Name => text(&one.name, &other.name),
        Column::User => text(&one.user, &other.user),
        Column::Status => one.state.cmp(&other.state),
        Column::VirtualMemory => one.virtual_memory.cmp(&other.virtual_memory),
        Column::ResidentMemory => one.resident_memory.cmp(&other.resident_memory),
        Column::WritableMemory => one.writable_memory.cmp(&other.writable_memory),
        Column::SharedMemory => one.shared_memory.cmp(&other.shared_memory),
        Column::Cpu => one.cpu.total_cmp(&other.cpu),
        Column::CpuTime => one.cpu_time.cmp(&other.cpu_time),
        Column::Started => one.started.cmp(&other.started),
        Column::Nice => one.nice.cmp(&other.nice),
        Column::Pid => Ordering::Equal,
        Column::SecurityContext => optional(
            one.security_context.as_ref(),
            other.security_context.as_ref(),
        ),
        Column::CommandLine => text(&one.arguments, &other.arguments),
        Column::Memory => one.memory.cmp(&other.memory),
        Column::WaitingChannel => {
            optional(one.waiting_channel.as_ref(), other.waiting_channel.as_ref())
        }
        Column::ControlGroup => optional(one.control_group.as_ref(), other.control_group.as_ref()),
        Column::DiskReadTotal => one.disk_read_total.cmp(&other.disk_read_total),
        Column::DiskWriteTotal => one.disk_write_total.cmp(&other.disk_write_total),
        Column::DiskRead => rates(one.disk_read, other.disk_read),
        Column::DiskWrite => rates(one.disk_write, other.disk_write),
        Column::Priority => other.nice.cmp(&one.nice),
    };
    by.then_with(|| one.pid.cmp(&other.pid))
}

/// Two rates, one the person may not know lowest.
fn rates(one: Option<f64>, other: Option<f64>) -> Ordering {
    match (one, other) {
        (Some(one), Some(other)) => one.total_cmp(&other),
        (one, other) => one.is_some().cmp(&other.is_some()),
    }
}

/// The dependencies view's forest of the `rows` that `shown` keeps: each
/// such row's ID once, in the rows' order, with the ID of the parent it
/// hangs under -- where `dependencies` asks for the tree and its parent is
/// shown too -- or none, a root. Without the tree every row is a root.
///
/// The kernel's parents make a forest, but two reads of the processes do
/// not: a process that ended and whose ID was given to another meanwhile
/// can make a row its own ancestor. Such a cycle is broken at its row of
/// the lowest ID, which becomes a root, so that the result is always a
/// forest and the same whatever the rows' order (§5d rule 41). A second row
/// of an ID is passed over.
#[must_use]
pub fn forest(
    rows: &[Process],
    shown: impl Fn(&Process) -> bool,
    dependencies: bool,
) -> Vec<(u32, Option<u32>)> {
    let mut parents: BTreeMap<u32, Option<u32>> = BTreeMap::new();
    let mut order = Vec::new();
    for row in rows.iter().filter(|row| shown(row)) {
        if parents.insert(row.pid, None).is_none() {
            order.push(row);
        }
    }
    if dependencies {
        let pids: Vec<u32> = parents.keys().copied().collect();
        for row in &order {
            let parent =
                (row.parent != row.pid && parents.contains_key(&row.parent)).then_some(row.parent);
            parents.insert(row.pid, parent);
        }
        for pid in pids {
            broken(&mut parents, pid);
        }
    }
    order
        .into_iter()
        .map(|row| (row.pid, parents.get(&row.pid).copied().flatten()))
        .collect()
}

/// The cycle `pid`'s ancestors lead into, where they lead into one, broken
/// at its lowest ID.
fn broken(parents: &mut BTreeMap<u32, Option<u32>>, pid: u32) {
    let mut path = vec![pid];
    let mut at = pid;
    while let Some(Some(parent)) = parents.get(&at).copied() {
        if let Some(start) = path.iter().position(|seen| *seen == parent) {
            // The cycle is the path from the parent seen before, which is
            // its first member, so its lowest ID is never missing.
            let lowest = path[start..]
                .iter()
                .fold(parent, |lowest, &pid| lowest.min(pid));
            parents.insert(lowest, None);
            return;
        }
        path.push(parent);
        at = parent;
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use proptest::collection::vec;
    use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, proptest};

    use super::{
        Column, Process, Shown, Unknown, UnknownColumn, base_name, compare, forest, matches,
        messages, name, note, rates,
    };
    use crate::proc::stat::State;
    use crate::sample::Extra;

    fn process(pid: u32, name: &str) -> Process {
        Process {
            pid,
            parent: 1,
            name: name.to_owned(),
            uid: 1000,
            user: "ada".to_owned(),
            state: State::Sleeping,
            cpu: 0.0,
            memory: 0,
            virtual_memory: 0,
            resident_memory: 0,
            shared_memory: 0,
            writable_memory: None,
            cpu_time: 0,
            started: 0,
            nice: 0,
            priority: 20,
            disk_read: None,
            disk_write: None,
            disk_read_total: None,
            disk_write_total: None,
            security_context: None,
            waiting_channel: None,
            control_group: None,
            start_ticks: 1,
            arguments: String::new(),
        }
    }

    /// `pid` under `parent`.
    fn child(pid: u32, parent: u32) -> Process {
        Process {
            parent,
            ..process(pid, "p")
        }
    }

    fn strings(arguments: &[&str]) -> Vec<String> {
        arguments
            .iter()
            .map(|argument| (*argument).to_owned())
            .collect()
    }

    #[test]
    fn a_name_cut_by_the_kernel_is_taken_whole_from_the_arguments() {
        assert_eq!(
            name(
                "gnome-system-mo",
                &strings(&["/usr/bin/gnome-system-monitor"])
            ),
            "gnome-system-monitor"
        );
        assert_eq!(
            name(
                "update-notifie",
                &strings(&["/usr/bin/python3", "/usr/lib/update-notifier"])
            ),
            "update-notifier"
        );
        assert_eq!(name("bash", &strings(&["-bash"])), "bash");
        assert_eq!(name("kworker/0:1", &[]), "kworker/0:1");
        assert_eq!(name("a", &strings(&["x", "y", "/a/abc"])), "a");
        assert_eq!(base_name("/usr/bin/"), "bin");
        assert_eq!(base_name("///"), "/");
        assert_eq!(base_name(""), ".");
        assert_eq!(base_name("plain"), "plain");
    }

    #[test]
    fn whose_processes_are_shown_follows_the_choice() {
        let mut other = process(2, "sshd");
        other.uid = 0;
        let mut running = process(3, "cc1");
        running.state = State::Running;
        let mine = process(1, "bash");
        assert!(Shown::All.shows(&other, 1000));
        assert!(Shown::Mine.shows(&mine, 1000));
        assert!(!Shown::Mine.shows(&other, 1000));
        assert!(Shown::Active.shows(&running, 1000));
        assert!(!Shown::Active.shows(&mine, 1000));
        assert_eq!(Shown::default(), Shown::Mine);
        for shown in [Shown::All, Shown::Mine, Shown::Active] {
            assert_eq!(shown.word().parse::<Shown>(), Ok(shown));
        }
        let unknown = "mine".parse::<Shown>().expect_err("no choice");
        assert_eq!(
            unknown,
            Unknown {
                word: "mine".to_owned()
            }
        );
        assert_eq!(
            unknown.to_string(),
            "\"mine\" names no choice of whose processes are shown: all, user or active"
        );
    }

    #[test]
    fn a_search_matches_any_word_in_any_field_case_aside() {
        let mut row = process(4242, "Firefox");
        row.arguments = "/usr/lib/firefox/firefox -contentproc".to_owned();
        assert!(matches(&row, ""));
        assert!(matches(&row, "  |"));
        assert!(matches(&row, "fire"));
        assert!(matches(&row, "FIREFOX"));
        assert!(matches(&row, "ADA"));
        assert!(matches(&row, "424"));
        assert!(matches(&row, "contentproc"));
        assert!(matches(&row, "nothing|fox"));
        assert!(matches(&row, "nothing fox"));
        assert!(!matches(&row, "chromium"));
        assert!(!matches(&row, "c++"));
        // Accents fold away either way round, as the desktop's every
        // search folds them; a mark alone is no word.
        let mut accented = process(7, "Caf\u{e9}");
        accented.user = "J\u{fc}rgen".to_owned();
        assert!(matches(&accented, "cafe"));
        assert!(matches(&accented, "JURGEN"));
        assert!(matches(&row, "f\u{ee}refox"));
        assert!(matches(&row, "\u{301}"));
        assert!(!matches(&row, "\u{301} chromium"));
        // Any white space parts words, the ideographic space too; a space
        // the folding makes, of the spacing diaeresis, does not.
        assert!(matches(&row, "nothing\u{3000}fox"));
        assert!(
            matches(&accented, "\u{3000}"),
            "white space alone keeps all"
        );
        assert!(!matches(&row, "nothing\u{a8}fox"));
    }

    #[test]
    fn a_column_orders_by_its_values_then_by_id() {
        let mut one = process(1, "b");
        let mut other = process(2, "B");
        // Lower case first, where the letters are alike.
        assert_eq!(compare(Column::Name, &one, &other), Ordering::Less);
        assert_eq!(compare(Column::Name, &other, &one), Ordering::Greater);
        assert_eq!(compare(Column::Pid, &one, &other), Ordering::Less);
        one.cpu = 2.0;
        assert_eq!(compare(Column::Cpu, &one, &other), Ordering::Greater);
        one.disk_read = None;
        other.disk_read = Some(0.0);
        assert_eq!(compare(Column::DiskRead, &one, &other), Ordering::Less);
        for column in [Column::Memory, Column::DiskWrite] {
            assert_eq!(compare(column, &one, &other), Ordering::Less, "{column:?}");
        }
        assert_eq!(rates(Some(1.0), Some(2.0)), Ordering::Less);
        assert_eq!(rates(Some(1.0), None), Ordering::Greater);
        assert_eq!(rates(None, None), Ordering::Equal);
    }

    /// Verifies: R23.4. Technique: partition. Oracle: specification (the
    /// one order of names, decision 0205).
    #[test]
    fn a_column_of_text_is_in_the_desktops_one_order_of_names() {
        let names = [
            "kworker/10:2",
            "kworker/2:1",
            "\u{C9}vince",
            "evolution",
            "Xorg",
        ];
        let mut rows: Vec<Process> = names
            .iter()
            .zip(1..)
            .map(|(name, pid)| {
                let mut row = process(pid, name);
                row.user = (*name).to_owned();
                row.arguments = (*name).to_owned();
                row
            })
            .collect();
        for column in [Column::Name, Column::User, Column::CommandLine] {
            rows.sort_by(|one, other| compare(column, one, other));
            let sorted: Vec<&str> = rows.iter().map(|row| row.name.as_str()).collect();
            assert_eq!(
                sorted,
                [
                    "\u{C9}vince",
                    "evolution",
                    "kworker/2:1",
                    "kworker/10:2",
                    "Xorg"
                ],
                "{column:?}"
            );
        }
    }

    #[test]
    fn every_column_orders_by_its_own_value() {
        let low = process(2, "a");
        let mut high = process(1, "b");
        high.user = "bob".to_owned();
        high.state = State::Zombie;
        high.virtual_memory = 1;
        high.resident_memory = 1;
        high.writable_memory = Some(1);
        high.shared_memory = 1;
        high.cpu = 1.0;
        high.cpu_time = 1;
        high.started = 1;
        high.nice = 1;
        high.security_context = Some("b".to_owned());
        high.arguments = "b".to_owned();
        high.memory = 1;
        high.waiting_channel = Some("b".to_owned());
        high.control_group = Some("b".to_owned());
        high.disk_read_total = Some(1);
        high.disk_write_total = Some(1);
        high.disk_read = Some(1.0);
        high.disk_write = Some(1.0);
        for column in Column::ALL {
            let expected = match column {
                // By the ID alone, 1 before 2; and the priority falls as
                // the nice value rises.
                Column::Pid | Column::Priority => Ordering::Less,
                _ => Ordering::Greater,
            };
            assert_eq!(compare(column, &high, &low), expected, "{column:?}");
        }
        let mut known = low.clone();
        known.security_context = Some("a".to_owned());
        assert_eq!(
            compare(Column::SecurityContext, &known, &high),
            Ordering::Less
        );
    }

    #[test]
    fn a_column_is_named_by_its_word_and_titled_as_upstream() {
        for column in Column::ALL {
            assert_eq!(column.word().parse::<Column>(), Ok(column));
        }
        let unknown = "x-server-memory".parse::<Column>().expect_err("no column");
        assert_eq!(
            unknown,
            UnknownColumn {
                word: "x-server-memory".to_owned()
            }
        );
        assert_eq!(
            unknown.to_string(),
            "\"x-server-memory\" names no column of the processes"
        );
        assert_eq!(Column::Cpu.title().identifier, "CPU");
        assert_eq!(Column::Pid.title().identifier, "ID");
        assert_eq!(Column::DiskReadTotal.title().identifier, "Disk Read Total");
        assert_eq!(messages().len(), Column::ALL.len());
        assert_eq!(
            note(Column::WaitingChannel.title()),
            Some(
                "xgettext: combined noun, the function the process is waiting in, see wchan ps(1)"
            )
        );
        assert_eq!(note(Column::Name.title()), None);
        let numeric: Vec<Column> = Column::ALL
            .into_iter()
            .filter(|column| column.is_numeric())
            .collect();
        assert_eq!(numeric.len(), 13);
        assert!(!Column::Started.is_numeric() && !Column::Priority.is_numeric());
        assert_eq!(Column::WritableMemory.extra(), Some(Extra::Writable));
        assert_eq!(
            Column::SecurityContext.extra(),
            Some(Extra::SecurityContext)
        );
        assert_eq!(Column::WaitingChannel.extra(), Some(Extra::WaitingChannel));
        assert_eq!(Column::ControlGroup.extra(), Some(Extra::ControlGroup));
        assert_eq!(Column::Memory.extra(), None);
    }

    #[test]
    fn a_tree_hangs_each_shown_row_under_its_shown_parent() {
        let rows = [
            child(1, 0),
            child(10, 1),
            child(11, 10),
            child(12, 99),
            child(13, 13),
            child(10, 7),
        ];
        assert_eq!(
            forest(&rows, |_| true, true),
            [
                (1, None),
                (10, Some(1)),
                (11, Some(10)),
                (12, None),
                (13, None)
            ]
        );
        assert_eq!(
            forest(&rows, |row| row.pid != 10, true),
            [(1, None), (11, None), (12, None), (13, None)]
        );
        assert_eq!(
            forest(&rows, |_| true, false),
            [(1, None), (10, None), (11, None), (12, None), (13, None)]
        );
    }

    #[test]
    fn a_cycle_two_reads_forged_is_broken_at_its_lowest_id() {
        let rows = [child(5, 7), child(7, 6), child(6, 5), child(8, 6)];
        assert_eq!(
            forest(&rows, |_| true, true),
            [(5, None), (7, Some(6)), (6, Some(5)), (8, Some(6))]
        );
    }

    /// Rows of IDs 1 to 12, each under a parent drawn among 0 to 12.
    fn rows() -> impl Strategy<Value = Vec<Process>> {
        vec(0_u32..=12, 12).prop_map(|parents| {
            parents
                .into_iter()
                .zip(1_u32..)
                .map(|(parent, pid)| child(pid, parent))
                .collect::<Vec<Process>>()
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_dependencies_are_a_forest_whatever_the_order_of_the_rows(
            (rows, shuffled) in rows().prop_flat_map(|rows| (Just(rows.clone()), Just(rows).prop_shuffle())),
            hidden in 0_u32..=12,
        ) {
            let shown = |row: &Process| row.pid != hidden;
            let tree = forest(&rows, shown, true);
            prop_assert_eq!(tree.len(), rows.iter().filter(|row| shown(row)).count());
            let parent_of = |pid: u32| tree.iter().find(|(id, _)| *id == pid).and_then(|(_, parent)| *parent);
            for (pid, _) in &tree {
                let mut at = *pid;
                let mut steps = 0;
                while let Some(parent) = parent_of(at) {
                    prop_assert!(parent != hidden);
                    at = parent;
                    steps += 1;
                    prop_assert!(steps <= tree.len(), "a cycle through {}", pid);
                }
            }
            let mut again = forest(&shuffled, shown, true);
            let mut sorted = tree.clone();
            again.sort_unstable();
            sorted.sort_unstable();
            prop_assert_eq!(again, sorted);
        }
    }
}
